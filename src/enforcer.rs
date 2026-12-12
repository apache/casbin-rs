// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use crate::{
    adapter::{Adapter, Filter},
    convert::{EnforceArgs, TryIntoAdapter, TryIntoModel},
    core_api::CoreApi,
    detector::{DefaultDetector, Detector},
    effector::{DefaultEffector, EffectKind, Effector},
    emitter::{Event, EventData, EventEmitter},
    error::{ModelError, PolicyError, RequestError},
    get_or_err, get_or_err_with_context,
    management_api::MgmtApi,
    matcher_index::{Candidates, MatcherIndex, MIN_INDEXED_POLICY_SIZE},
    model::{
        function_map::register_fallible_functions, key_match, Assertion,
        FunctionMap, Model, OperatorFunction,
    },
    rbac::{DefaultRoleManager, RoleManager},
    register_g_function,
    util::{escape_assertion, escape_eval},
    Result,
};

use crate::model::DefaultModel;

#[cfg(any(feature = "logging", feature = "watcher"))]
use crate::emitter::notify_logger_and_watcher;

#[cfg(feature = "watcher")]
use crate::watcher::Watcher;

#[cfg(feature = "logging")]
use crate::{DefaultLogger, Logger};

use async_trait::async_trait;
use hashlink::LinkedHashSet;
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use rhai::{
    def_package,
    packages::{
        ArithmeticPackage, BasicArrayPackage, BasicMapPackage, LogicPackage,
        Package,
    },
    Dynamic, Engine, EvalAltResult, ImmutableString, Scope, AST,
};

def_package! {
    pub CasbinPackage(lib) {
        ArithmeticPackage::init(lib);
        LogicPackage::init(lib);
        BasicArrayPackage::init(lib);
        BasicMapPackage::init(lib);

        lib.set_native_fn("escape_assertion", |s: ImmutableString| {
            Ok(escape_assertion(&s))
        });
    }
}

static CASBIN_PACKAGE: Lazy<CasbinPackage> = Lazy::new(CasbinPackage::new);

use std::{
    borrow::Cow,
    cmp::{max, Reverse},
    collections::{HashMap, HashSet},
    sync::Arc,
};

pub(crate) type ExplainedRules = Option<Vec<Vec<String>>>;

type Subject = (String, String);

fn visit_subjects<'a>(
    root: &'a Subject,
    children: &'a HashMap<Subject, Vec<Subject>>,
    back_edges: &mut HashSet<(&'a Subject, &'a Subject)>,
) -> Vec<&'a Subject> {
    let mut order = Vec::new();
    let mut done = HashSet::new();
    let mut on_path = HashSet::from([root]);
    let mut stack = vec![(root, 0)];
    while let Some((node, i)) = stack.pop() {
        let next = children.get(node).and_then(|nodes| nodes.get(i));
        let Some(child) = next else {
            on_path.remove(node);
            done.insert(node);
            order.push(node);
            continue;
        };
        stack.push((node, i + 1));
        if on_path.contains(child) {
            back_edges.insert((node, child));
        } else if !done.contains(child) {
            on_path.insert(child);
            stack.push((child, 0));
        }
    }
    order
}

fn subject_hierarchy(
    policies: &LinkedHashSet<Vec<String>>,
) -> HashMap<Subject, usize> {
    let mut children: HashMap<Subject, Vec<Subject>> = HashMap::new();
    let mut parents = Vec::new();
    for rule in policies.iter().filter(|rule| rule.len() >= 2) {
        let domain = rule.get(2).cloned().unwrap_or_default();
        let child = (domain.clone(), rule[0].clone());
        let parent = (domain, rule[1].clone());
        parents.push(parent.clone());
        children.entry(parent).or_default().push(child);
    }

    let nested: HashSet<_> = children.values().flatten().collect();
    let mut seen = HashSet::new();
    let mut roots: Vec<_> = parents
        .iter()
        .rev()
        .filter(|x| !nested.contains(x) && seen.insert(*x))
        .collect();
    roots.reverse();

    let mut levels = HashMap::new();
    for root in roots {
        let mut back_edges = HashSet::new();
        let order = visit_subjects(root, &children, &mut back_edges);
        let mut depths = HashMap::from([(root, 0)]);
        for node in order.into_iter().rev() {
            let level = depths[node];
            for child in children.get(node).into_iter().flatten() {
                if !back_edges.contains(&(node, child)) {
                    let depth = depths.entry(child).or_insert(0);
                    *depth = max(*depth, level + 1);
                }
            }
            levels.insert(node.clone(), level);
        }
    }

    for node in nested {
        levels.entry(node.clone()).or_insert(1);
    }
    levels
}

type EventCallback = fn(&mut Enforcer, EventData);

/// Enforcer is the main interface for authorization enforcement and policy management.
pub struct Enforcer {
    model: Box<dyn Model>,
    adapter: Box<dyn Adapter>,
    fm: FunctionMap,
    eft: Box<dyn Effector>,
    default_effector: bool,
    detectors: Vec<Box<dyn Detector>>,
    rm_map: HashMap<String, Arc<RwLock<dyn RoleManager>>>,
    pub(crate) matcher_index: MatcherIndex,
    enabled: bool,
    auto_save: bool,
    auto_build_role_links: bool,
    #[cfg(feature = "watcher")]
    auto_notify_watcher: bool,
    #[cfg(feature = "watcher")]
    watcher: Option<Box<dyn Watcher>>,
    events: HashMap<Event, Vec<EventCallback>>,
    engine: Engine,
    #[cfg(feature = "logging")]
    logger: Box<dyn Logger>,
}

pub struct EnforceContext {
    pub r_type: String,
    pub p_type: String,
    pub e_type: String,
    pub m_type: String,
}

impl EnforceContext {
    pub fn new(suffix: &str) -> Self {
        Self {
            r_type: format!("r{}", suffix),
            p_type: format!("p{}", suffix),
            e_type: format!("e{}", suffix),
            m_type: format!("m{}", suffix),
        }
    }
    pub fn get_cache_key(&self) -> String {
        format!(
            "EnforceContext{{{}-{}-{}-{}}}",
            self.r_type, self.p_type, self.e_type, self.m_type,
        )
    }
}

impl EventEmitter<Event> for Enforcer {
    fn on(&mut self, e: Event, f: fn(&mut Self, EventData)) {
        self.events.entry(e).or_default().push(f)
    }

    fn off(&mut self, e: Event) {
        self.events.remove(&e);
    }

    fn emit(&mut self, e: Event, d: EventData) {
        if let Some(cbs) = self.events.get(&e) {
            for cb in cbs.clone().iter() {
                cb(self, d.clone())
            }
        }
    }
}

impl Enforcer {
    pub(crate) fn private_enforce(
        &self,
        rvals: &[Dynamic],
    ) -> Result<(bool, ExplainedRules)> {
        if !self.enabled {
            return Ok((true, None));
        }

        let mut scope: Scope = Scope::new();

        let r_ast = get_or_err!(self, "r", ModelError::R, "request");
        let p_ast = get_or_err!(self, "p", ModelError::P, "policy");
        let m_ast = get_or_err!(self, "m", ModelError::M, "matcher");
        let e_ast = get_or_err!(self, "e", ModelError::E, "effector");

        if r_ast.tokens.len() != rvals.len() {
            return Err(RequestError::UnmatchRequestDefinition(
                r_ast.tokens.len(),
                rvals.len(),
            )
            .into());
        }

        for (rtoken, rval) in r_ast.tokens.iter().zip(rvals.iter()) {
            scope.push_constant_dynamic(rtoken, rval.to_owned());
        }

        let compiled;
        let cached = self
            .model
            .as_any()
            .downcast_ref::<DefaultModel>()
            .and_then(|m| {
                m.get_compiled_matcher_with_source("m", &m_ast.value)
            });
        let (m_source, m_ast_compiled) = if let Some((source, ast)) = cached {
            (Cow::Borrowed(source), ast)
        } else {
            let source = escape_eval(&m_ast.value);
            compiled = self
                .engine
                .compile_expression(source.as_ref())
                .map_err(Into::<Box<EvalAltResult>>::into)?;
            (source, &compiled)
        };

        if p_ast.get_policy().is_empty() {
            // No policy rows: bind policy tokens to unit so that only the
            // parts of the matcher that do not depend on a policy can allow.
            for token in p_ast.tokens.iter() {
                scope.push_constant(token, ());
            }

            let eval_result = self
                .engine
                .eval_ast_with_scope::<bool>(&mut scope, m_ast_compiled)
                .unwrap_or(false);
            let eft = if eval_result {
                EffectKind::Allow
            } else {
                EffectKind::Indeterminate
            };

            let mut eft_stream = self.eft.new_stream(&e_ast.value, 1);
            eft_stream.push_effect(eft);

            return Ok((eft_stream.next(), None));
        }

        if let Some(Candidates { rules, positions }) =
            self.matcher_index_candidates("m", &m_source, r_ast, p_ast, rvals)
        {
            return self.eval_policies(
                &mut scope,
                p_ast,
                &e_ast.value,
                m_ast_compiled,
                positions.iter().map(|&i| &rules[i]),
            );
        }

        self.eval_policies(
            &mut scope,
            p_ast,
            &e_ast.value,
            m_ast_compiled,
            p_ast.get_policy().iter(),
        )
    }

    pub(crate) fn private_enforce_with_context(
        &self,
        ctx: EnforceContext,
        rvals: &[Dynamic],
    ) -> Result<(bool, ExplainedRules)> {
        if !self.enabled {
            return Ok((true, None));
        }

        let mut scope: Scope = Scope::new();
        let r_ast = get_or_err_with_context!(
            self,
            "r",
            &ctx.r_type,
            ModelError::R,
            "request"
        );
        let p_ast = get_or_err_with_context!(
            self,
            "p",
            &ctx.p_type,
            ModelError::P,
            "policy"
        );
        let m_ast = get_or_err_with_context!(
            self,
            "m",
            &ctx.m_type,
            ModelError::M,
            "matcher"
        );
        let e_ast = get_or_err_with_context!(
            self,
            "e",
            &ctx.e_type,
            ModelError::E,
            "effector"
        );

        if r_ast.tokens.len() != rvals.len() {
            return Err(RequestError::UnmatchRequestDefinition(
                r_ast.tokens.len(),
                rvals.len(),
            )
            .into());
        }

        for (rtoken, rval) in r_ast.tokens.iter().zip(rvals.iter()) {
            scope.push_constant_dynamic(rtoken, rval.to_owned());
        }

        let compiled;
        let cached = self
            .model
            .as_any()
            .downcast_ref::<DefaultModel>()
            .and_then(|m| {
                m.get_compiled_matcher_with_source(&ctx.m_type, &m_ast.value)
            });
        let (m_source, m_ast_compiled) = if let Some((source, ast)) = cached {
            (Cow::Borrowed(source), ast)
        } else {
            let source = escape_eval(&m_ast.value);
            compiled = self
                .engine
                .compile_expression(source.as_ref())
                .map_err(Into::<Box<EvalAltResult>>::into)?;
            (source, &compiled)
        };

        if p_ast.get_policy().is_empty() {
            // No policy rows: bind policy tokens to unit so that only the
            // parts of the matcher that do not depend on a policy can allow.
            for token in p_ast.tokens.iter() {
                scope.push_constant(token, ());
            }

            let eval_result = self
                .engine
                .eval_ast_with_scope::<bool>(&mut scope, m_ast_compiled)
                .unwrap_or(false);
            let eft = if eval_result {
                EffectKind::Allow
            } else {
                EffectKind::Indeterminate
            };

            let mut eft_stream = self.eft.new_stream(&e_ast.value, 1);
            eft_stream.push_effect(eft);

            return Ok((eft_stream.next(), None));
        }

        if let Some(Candidates { rules, positions }) = self
            .matcher_index_candidates(
                &ctx.m_type,
                &m_source,
                r_ast,
                p_ast,
                rvals,
            )
        {
            return self.eval_policies(
                &mut scope,
                p_ast,
                &e_ast.value,
                m_ast_compiled,
                positions.iter().map(|&i| &rules[i]),
            );
        }

        self.eval_policies(
            &mut scope,
            p_ast,
            &e_ast.value,
            m_ast_compiled,
            p_ast.get_policy().iter(),
        )
    }

    fn matcher_index_candidates(
        &self,
        m_key: &str,
        source: &str,
        r_ast: &Assertion,
        p_ast: &Assertion,
        rvals: &[Dynamic],
    ) -> Option<Candidates> {
        if self.matcher_index.disabled
            || !self.default_effector
            || p_ast.get_policy().len() < MIN_INDEXED_POLICY_SIZE
        {
            return None;
        }
        self.matcher_index.candidates(
            m_key,
            source,
            r_ast,
            p_ast,
            self.model.get_model().get("g"),
            &self.fm.fm,
            &self.rm_map,
            rvals,
        )
    }

    // Evaluates the rules in order and merges their effects. The rules left
    // out by the matcher index cannot match, so the default effector reaches
    // the same decision when it merges the candidates as a policy of their
    // own, and no candidates behave like one rule that does not match.
    fn eval_policies<'a>(
        &self,
        scope: &mut Scope,
        p_ast: &Assertion,
        effect: &str,
        matcher: &AST,
        policies: impl ExactSizeIterator<Item = &'a Vec<String>>,
    ) -> Result<(bool, ExplainedRules)> {
        let scope_len = scope.len();
        let eft_token = format!("{}_eft", p_ast.key);
        let eft_index = p_ast.tokens.iter().position(|x| x == &eft_token);

        let policy_len = policies.len();
        let mut eft_stream = self.eft.new_stream(effect, max(policy_len, 1));
        if policy_len == 0 {
            eft_stream.push_effect(EffectKind::Indeterminate);
        }

        #[cfg(feature = "explain")]
        let mut evaluated = Vec::new();
        for pvals in policies {
            #[cfg(feature = "explain")]
            evaluated.push(pvals);
            scope.rewind(scope_len);

            if p_ast.tokens.len() != pvals.len() {
                return Err(PolicyError::UnmatchPolicyDefinition(
                    p_ast.tokens.len(),
                    pvals.len(),
                )
                .into());
            }
            for (ptoken, pval) in p_ast.tokens.iter().zip(pvals.iter()) {
                scope.push_constant(ptoken, pval.to_owned());
            }

            let eval_result =
                self.engine.eval_ast_with_scope::<bool>(scope, matcher)?;
            let eft = match eft_index {
                Some(j) if eval_result => {
                    let p_eft = &pvals[j];
                    if p_eft == "deny" {
                        EffectKind::Deny
                    } else if p_eft == "allow" {
                        EffectKind::Allow
                    } else {
                        EffectKind::Indeterminate
                    }
                }
                None if eval_result => EffectKind::Allow,
                _ => EffectKind::Indeterminate,
            };

            if eft_stream.push_effect(eft) {
                break;
            }
        }

        Ok((eft_stream.next(), {
            #[cfg(feature = "explain")]
            {
                eft_stream.explain().map(|indices| {
                    indices
                        .into_iter()
                        .filter_map(|i| evaluated.get(i).map(|x| (*x).clone()))
                        .collect()
                })
            }
            #[cfg(not(feature = "explain"))]
            {
                None
            }
        }))
    }

    fn register_function(engine: &mut Engine, key: &str, f: OperatorFunction) {
        match f {
            OperatorFunction::Arg0(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg1(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg2(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg3(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg4(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg5(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg6(func) => {
                engine.register_fn(key, func);
            }
            OperatorFunction::Arg0Closure(func) => {
                engine.register_fn(key, move || func());
            }
            OperatorFunction::Arg1Closure(func) => {
                engine.register_fn(key, move |a: Dynamic| func(a));
            }
            OperatorFunction::Arg2Closure(func) => {
                engine
                    .register_fn(key, move |a: Dynamic, b: Dynamic| func(a, b));
            }
            OperatorFunction::Arg3Closure(func) => {
                engine.register_fn(
                    key,
                    move |a: Dynamic, b: Dynamic, c: Dynamic| func(a, b, c),
                );
            }
            OperatorFunction::Arg4Closure(func) => {
                engine.register_fn(
                    key,
                    move |a: Dynamic, b: Dynamic, c: Dynamic, d: Dynamic| {
                        func(a, b, c, d)
                    },
                );
            }
            OperatorFunction::Arg5Closure(func) => {
                engine.register_fn(
                    key,
                    move |a: Dynamic,
                          b: Dynamic,
                          c: Dynamic,
                          d: Dynamic,
                          e: Dynamic| func(a, b, c, d, e),
                );
            }
            OperatorFunction::Arg6Closure(func) => {
                engine.register_fn(
                    key,
                    move |a: Dynamic,
                          b: Dynamic,
                          c: Dynamic,
                          d: Dynamic,
                          e: Dynamic,
                          f: Dynamic| {
                        func(a, b, c, d, e, f)
                    },
                );
            }
        }
    }

    fn init_rm_map(&mut self) {
        let model = self.model.get_model();
        let token = |sec: &str| {
            model
                .get(sec)
                .and_then(|asts| asts.get(sec))
                .and_then(|ast| ast.tokens.get(1))
        };
        let domain_key_match = match (token("r"), token("p")) {
            (Some(r_dom), Some(p_dom)) => model
                .get("m")
                .and_then(|asts| asts.get("m"))
                .is_some_and(|ast| {
                    ast.value
                        .contains(&format!("keyMatch({}, {})", r_dom, p_dom))
                }),
            _ => false,
        };
        if let Some(ast_map) = model.get("g") {
            for (ptype, ast) in ast_map {
                self.rm_map.entry(ptype.to_owned()).or_insert_with(|| {
                    let mut rm = DefaultRoleManager::new(10);
                    if domain_key_match && ast.role_token_count() > 2 {
                        rm.matching_fn(None, Some(key_match));
                    }
                    Arc::new(RwLock::new(rm))
                });
            }
        }
        self.rm_map.entry("g".to_owned()).or_insert_with(|| {
            Arc::new(RwLock::new(DefaultRoleManager::new(10)))
        });
    }

    fn sort_policies(&mut self) {
        let model = self.model.get_mut_model();
        let effects: HashMap<String, String> = model
            .get("e")
            .map(|asts| {
                asts.iter()
                    .map(|(k, ast)| (k.clone(), ast.value.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let uses_subject_priority = |ptype: &str| {
            let etype = format!("e{}", ptype.strip_prefix('p').unwrap_or(""));
            effects
                .get(&etype)
                .or_else(|| effects.get("e"))
                .is_some_and(|v| v == "subjectPriority(p_eft) || deny")
        };
        let hierarchy = model
            .get("p")
            .filter(|asts| asts.keys().any(|k| uses_subject_priority(k)))
            .and_then(|_| model.get("g").and_then(|asts| asts.get("g")))
            .map(|ast| subject_hierarchy(&ast.policy));

        if let Some(asts) = model.get_mut("p") {
            for (ptype, ast) in asts.iter_mut() {
                let hierarchy =
                    hierarchy.as_ref().filter(|_| uses_subject_priority(ptype));
                let dom_index = ast
                    .tokens
                    .iter()
                    .position(|t| *t == format!("{}_dom", ptype));
                let priority_index = ast
                    .tokens
                    .iter()
                    .position(|t| *t == format!("{}_priority", ptype));
                if hierarchy.is_none() && priority_index.is_none() {
                    continue;
                }

                let mut policies: Vec<Vec<String>> =
                    ast.policy.drain().collect();
                if let Some(hierarchy) = hierarchy {
                    policies.sort_by_key(|rule| {
                        let domain = dom_index
                            .and_then(|i| rule.get(i))
                            .map_or("", String::as_str);
                        let name = rule.first().map_or("", String::as_str);
                        Reverse(
                            hierarchy
                                .get(&(domain.to_owned(), name.to_owned()))
                                .copied()
                                .unwrap_or(0),
                        )
                    });
                }
                if let Some(i) = priority_index {
                    policies.sort_by_key(|rule| {
                        rule.get(i).and_then(|x| x.parse::<i64>().ok())
                    });
                }
                ast.policy = policies.into_iter().collect();
            }
        }
    }

    pub(crate) fn register_g_functions(&mut self) -> Result<()> {
        self.init_rm_map();
        if let Some(ast_map) = self.model.get_model().get("g") {
            for (fname, ast) in ast_map {
                register_g_function!(self, fname, ast);
            }
        }

        Ok(())
    }
}

type SavedPolicies = Vec<(String, String, LinkedHashSet<Vec<String>>)>;

fn take_policies(model: &mut dyn Model) -> SavedPolicies {
    let mut saved = Vec::new();
    for sec in ["p", "g"] {
        if let Some(ast_map) = model.get_mut_model().get_mut(sec) {
            for (ptype, ast) in ast_map.iter_mut() {
                saved.push((
                    sec.to_owned(),
                    ptype.clone(),
                    std::mem::take(&mut ast.policy),
                ));
            }
        }
    }
    saved
}

fn restore_policies(model: &mut dyn Model, saved: SavedPolicies) {
    for (sec, ptype, policy) in saved {
        if let Some(ast) = model
            .get_mut_model()
            .get_mut(&sec)
            .and_then(|ast_map| ast_map.get_mut(&ptype))
        {
            ast.policy = policy;
        }
    }
}

#[async_trait]
impl CoreApi for Enforcer {
    #[allow(clippy::box_default)]
    async fn new_raw<M: TryIntoModel, A: TryIntoAdapter>(
        m: M,
        a: A,
    ) -> Result<Self> {
        let model = m.try_into_model().await?;
        let adapter = a.try_into_adapter().await?;
        let fm = FunctionMap::default();
        let eft = Box::new(DefaultEffector);

        let mut engine = Engine::new_raw();

        engine.register_global_module(CASBIN_PACKAGE.as_shared_module());

        for (key, func) in fm.get_functions() {
            Self::register_function(&mut engine, key, func.clone());
        }
        register_fallible_functions(&mut engine);

        let mut e = Self {
            model,
            adapter,
            fm,
            eft,
            default_effector: true,
            detectors: vec![Box::new(DefaultDetector)],
            rm_map: HashMap::new(),
            matcher_index: MatcherIndex::default(),
            enabled: true,
            auto_save: true,
            auto_build_role_links: true,
            #[cfg(feature = "watcher")]
            auto_notify_watcher: true,
            #[cfg(feature = "watcher")]
            watcher: None,
            events: HashMap::new(),
            engine,
            #[cfg(feature = "logging")]
            logger: Box::new(DefaultLogger::default()),
        };

        #[cfg(any(feature = "logging", feature = "watcher"))]
        e.on(Event::PolicyChange, notify_logger_and_watcher);

        e.register_g_functions()?;

        // If using DefaultModel, compile matcher expressions
        if let Some(default_model) =
            e.model.as_any_mut().downcast_mut::<DefaultModel>()
        {
            default_model.compile_matchers(&e.engine)?;
        }

        Ok(e)
    }

    #[inline]
    async fn new<M: TryIntoModel, A: TryIntoAdapter>(
        m: M,
        a: A,
    ) -> Result<Self> {
        let mut e = Self::new_raw(m, a).await?;

        // Do not initialize the full policy when using a filtered adapter
        if !e.adapter.is_filtered() {
            e.load_policy().await?;
        }
        Ok(e)
    }

    #[inline]
    fn add_function(&mut self, fname: &str, f: OperatorFunction) {
        self.matcher_index.reset();
        self.fm.add_function(fname, f.clone());
        Self::register_function(&mut self.engine, fname, f);
    }

    #[inline]
    fn get_model(&self) -> &dyn Model {
        &*self.model
    }

    #[inline]
    fn get_mut_model(&mut self) -> &mut dyn Model {
        self.matcher_index.reset();
        &mut *self.model
    }

    #[inline]
    fn get_adapter(&self) -> &dyn Adapter {
        &*self.adapter
    }

    #[inline]
    fn get_mut_adapter(&mut self) -> &mut dyn Adapter {
        &mut *self.adapter
    }

    #[cfg(feature = "watcher")]
    #[inline]
    fn set_watcher(&mut self, w: Box<dyn Watcher>) {
        self.watcher = Some(w);
    }

    #[cfg(feature = "logging")]
    #[inline]
    fn get_logger(&self) -> &dyn Logger {
        &*self.logger
    }

    #[cfg(feature = "logging")]
    #[inline]
    fn set_logger(&mut self, l: Box<dyn Logger>) {
        self.logger = l;
    }

    #[cfg(feature = "watcher")]
    #[inline]
    fn get_watcher(&self) -> Option<&dyn Watcher> {
        if let Some(ref watcher) = self.watcher {
            Some(&**watcher)
        } else {
            None
        }
    }

    #[cfg(feature = "watcher")]
    #[inline]
    fn get_mut_watcher(&mut self) -> Option<&mut dyn Watcher> {
        if let Some(ref mut watcher) = self.watcher {
            Some(&mut **watcher)
        } else {
            None
        }
    }

    #[inline]
    fn get_role_manager(&self) -> Arc<RwLock<dyn RoleManager>> {
        Arc::clone(&self.rm_map["g"])
    }

    #[inline]
    fn set_role_manager(
        &mut self,
        rm: Arc<RwLock<dyn RoleManager>>,
    ) -> Result<()> {
        self.set_named_role_manager("g", rm)
    }

    #[inline]
    fn get_named_role_manager(
        &self,
        ptype: &str,
    ) -> Option<Arc<RwLock<dyn RoleManager>>> {
        self.rm_map.get(ptype).map(Arc::clone)
    }

    fn set_named_role_manager(
        &mut self,
        ptype: &str,
        rm: Arc<RwLock<dyn RoleManager>>,
    ) -> Result<()> {
        self.rm_map.insert(ptype.to_owned(), rm);
        if self.auto_build_role_links {
            self.build_role_links()?;
        }

        self.register_g_functions()
    }

    async fn set_model<M: TryIntoModel>(&mut self, m: M) -> Result<()> {
        self.model = m.try_into_model().await?;
        self.matcher_index.reset();

        // If using DefaultModel, recompile matcher expressions
        if let Some(default_model) =
            self.model.as_any_mut().downcast_mut::<DefaultModel>()
        {
            default_model.compile_matchers(&self.engine)?;
        }

        self.register_g_functions()?;
        self.load_policy().await?;
        Ok(())
    }

    async fn set_adapter<A: TryIntoAdapter>(&mut self, a: A) -> Result<()> {
        self.adapter = a.try_into_adapter().await?;
        self.load_policy().await?;
        Ok(())
    }

    #[inline]
    fn set_effector(&mut self, e: Box<dyn Effector>) {
        self.eft = e;
        self.default_effector = false;
    }

    fn set_detector(&mut self, d: Box<dyn Detector>) {
        self.detectors = vec![d];
    }

    fn set_detectors(&mut self, ds: Vec<Box<dyn Detector>>) {
        self.detectors = ds;
    }

    /// Runs every detector on the role managers of the role definitions
    /// without domains, and returns the first error found.
    fn run_detections(&self) -> Result<()> {
        let Some(asts) = self.model.get_model().get("g") else {
            return Ok(());
        };
        for (ptype, ast) in asts {
            if ast.role_token_count() > 2 {
                continue;
            }
            if let Some(rm) = self.rm_map.get(ptype) {
                let rm = rm.read();
                for d in &self.detectors {
                    d.check(&*rm)?;
                }
            }
        }
        Ok(())
    }

    /// Enforce decides whether a "subject" can access a "object" with the operation "action",
    /// input parameters are usually: (sub, obj, act).
    ///
    /// # Examples
    /// ```
    /// use casbin::prelude::*;
    /// #[cfg(feature = "runtime-async-std")]
    /// #[async_std::main]
    /// async fn main() -> Result<()> {
    ///     let mut e = Enforcer::new("examples/basic_model.conf", "examples/basic_policy.csv").await?;
    ///     assert_eq!(true, e.enforce(("alice", "data1", "read"))?);
    ///     Ok(())
    /// }
    ///
    /// #[cfg(feature = "runtime-tokio")]
    /// #[tokio::main]
    /// async fn main() -> Result<()> {
    ///     let mut e = Enforcer::new("examples/basic_model.conf", "examples/basic_policy.csv").await?;
    ///     assert_eq!(true, e.enforce(("alice", "data1", "read"))?);
    ///
    ///     Ok(())
    /// }
    /// #[cfg(all(not(feature = "runtime-async-std"), not(feature = "runtime-tokio")))]
    /// fn main() {}
    /// ```
    fn enforce<ARGS: EnforceArgs>(&self, rvals: ARGS) -> Result<bool> {
        let rvals = rvals.try_into_vec()?;
        #[allow(unused_variables)]
        let (authorized, rules) = self.private_enforce(&rvals)?;

        #[cfg(feature = "logging")]
        {
            self.logger.print_enforce_log(
                rvals.iter().map(|x| x.to_string()).collect(),
                authorized,
                false,
            );

            #[cfg(feature = "explain")]
            if let Some(rules) = rules {
                let rules: Vec<String> =
                    rules.iter().map(|x| x.join(", ")).collect();

                self.logger.print_explain_log(rules);
            }
        }

        Ok(authorized)
    }
    /// Enforce decides whether a "subject" can access a "object" with the operation "action",
    /// input parameters are usually: (sub, obj, act).
    /// this function will add suffix to each model eg. r2, p2, e2, m2, g2,
    ///
    /// # Examples
    /// ```
    /// use casbin::prelude::*;
    /// use casbin::EnforceContext;
    ///
    /// #[cfg(feature = "runtime-async-std")]
    /// #[async_std::main]
    /// async fn main() -> Result<()> {
    ///     let mut e = Enforcer::new("examples/multi_section_model.conf", "examples/multi_section_policy.csv").await?;
    ///     assert_eq!(true, e.enforce(("alice", "read", "project1"))?);
    ///     let ctx = EnforceContext::new("2");
    ///     assert_eq!(true, e.enforce_with_context(ctx, ("james", "execute"))?);
    ///     Ok(())
    /// }
    ///
    /// #[cfg(feature = "runtime-tokio")]
    /// #[tokio::main]
    /// async fn main() -> Result<()> {
    ///     let mut e = Enforcer::new("examples/multi_section_model.conf", "examples/multi_section_policy.csv").await?;
    ///     assert_eq!(true, e.enforce(("alice", "read", "project1"))?);
    ///     let ctx = EnforceContext::new("2");
    ///     assert_eq!(true, e.enforce_with_context(ctx, ("james", "execute"))?);
    ///
    ///     Ok(())
    /// }
    /// #[cfg(all(not(feature = "runtime-async-std"), not(feature = "runtime-tokio")))]
    /// fn main() {}
    /// ```
    fn enforce_with_context<ARGS: EnforceArgs>(
        &self,
        ctx: EnforceContext,
        rvals: ARGS,
    ) -> Result<bool> {
        let rvals = rvals.try_into_vec()?;
        #[allow(unused_variables)]
        let (authorized, rules) =
            self.private_enforce_with_context(ctx, &rvals)?;

        #[cfg(feature = "logging")]
        {
            self.logger.print_enforce_log(
                rvals.iter().map(|x| x.to_string()).collect(),
                authorized,
                false,
            );

            #[cfg(feature = "explain")]
            if let Some(rules) = rules {
                let rules: Vec<String> =
                    rules.iter().map(|x| x.join(", ")).collect();

                self.logger.print_explain_log(rules);
            }
        }

        Ok(authorized)
    }

    fn enforce_mut<ARGS: EnforceArgs>(&mut self, rvals: ARGS) -> Result<bool> {
        self.enforce(rvals)
    }

    #[cfg(feature = "explain")]
    fn enforce_ex<ARGS: EnforceArgs>(
        &self,
        rvals: ARGS,
    ) -> Result<(bool, Vec<Vec<String>>)> {
        let rvals = rvals.try_into_vec()?;
        #[allow(unused_variables)]
        let (authorized, rules) = self.private_enforce(&rvals)?;

        let rules = rules.unwrap_or_default();

        Ok((authorized, rules))
    }

    fn build_role_links(&mut self) -> Result<()> {
        for rm in self.rm_map.values() {
            rm.write().clear();
        }
        self.model.build_role_links(&self.rm_map)?;

        Ok(())
    }

    #[cfg(feature = "incremental")]
    fn build_incremental_role_links(&mut self, d: EventData) -> Result<()> {
        self.model.build_incremental_role_links(&self.rm_map, d)?;

        Ok(())
    }

    async fn load_policy(&mut self) -> Result<()> {
        self.matcher_index.reset();
        let saved = take_policies(&mut *self.model);
        self.model.clear_policy();
        if let Err(e) = self.adapter.load_policy(&mut *self.model).await {
            restore_policies(&mut *self.model, saved);
            return Err(e);
        }
        self.sort_policies();

        if self.auto_build_role_links {
            self.build_role_links()?;
        }

        self.run_detections()
    }

    async fn load_filtered_policy<'a>(&mut self, f: Filter<'a>) -> Result<()> {
        self.matcher_index.reset();
        let saved = take_policies(&mut *self.model);
        self.model.clear_policy();
        if let Err(e) =
            self.adapter.load_filtered_policy(&mut *self.model, f).await
        {
            restore_policies(&mut *self.model, saved);
            return Err(e);
        }
        self.sort_policies();

        if self.auto_build_role_links {
            self.build_role_links()?;
        }

        Ok(())
    }

    #[inline]
    fn is_filtered(&self) -> bool {
        self.adapter.is_filtered()
    }

    #[inline]
    fn is_enabled(&self) -> bool {
        self.enabled
    }

    async fn save_policy(&mut self) -> Result<()> {
        assert!(!self.is_filtered(), "cannot save filtered policy");

        self.matcher_index.reset();
        self.adapter.save_policy(&mut *self.model).await?;

        let mut policies = self.get_all_policy();
        let gpolicies = self.get_all_grouping_policy();

        policies.extend(gpolicies);

        #[cfg(any(feature = "logging", feature = "watcher"))]
        self.emit(Event::PolicyChange, EventData::SavePolicy(policies));

        Ok(())
    }

    #[inline]
    async fn clear_policy(&mut self) -> Result<()> {
        if self.auto_save {
            self.adapter.clear_policy().await?;
        }
        self.matcher_index.reset();
        self.model.clear_policy();
        if self.auto_build_role_links {
            for rm in self.rm_map.values() {
                rm.write().clear();
            }
        }

        #[cfg(any(feature = "logging", feature = "watcher"))]
        self.emit(Event::PolicyChange, EventData::ClearPolicy);

        Ok(())
    }

    #[inline]
    fn enable_enforce(&mut self, enabled: bool) {
        self.enabled = enabled;

        #[cfg(feature = "logging")]
        self.logger.print_status_log(enabled);
    }

    #[cfg(feature = "logging")]
    #[inline]
    fn enable_log(&mut self, enabled: bool) {
        self.logger.enable_log(enabled);
    }

    #[inline]
    fn enable_auto_save(&mut self, auto_save: bool) {
        self.auto_save = auto_save;
    }

    #[inline]
    fn enable_auto_build_role_links(&mut self, auto_build_role_links: bool) {
        self.auto_build_role_links = auto_build_role_links;
    }

    #[cfg(feature = "watcher")]
    #[inline]
    fn enable_auto_notify_watcher(&mut self, auto_notify_watcher: bool) {
        if !auto_notify_watcher {
            self.off(Event::PolicyChange);
        } else {
            self.on(Event::PolicyChange, notify_logger_and_watcher);
        }

        self.auto_notify_watcher = auto_notify_watcher;
    }

    #[inline]
    fn has_auto_save_enabled(&self) -> bool {
        self.auto_save
    }

    #[cfg(feature = "watcher")]
    #[inline]
    fn has_auto_notify_watcher_enabled(&self) -> bool {
        self.auto_notify_watcher
    }

    #[inline]
    fn has_auto_build_role_links_enabled(&self) -> bool {
        self.auto_build_role_links
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::*;

    fn is_send<T: Send>() -> bool {
        let _ = std::marker::PhantomData::<T>;
        true
    }

    fn is_sync<T: Sync>() -> bool {
        let _ = std::marker::PhantomData::<T>;
        true
    }

    #[test]
    fn test_send_sync() {
        assert!(is_send::<Enforcer>());
        assert!(is_sync::<Enforcer>());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_enforcer_swap_adapter_type() {
        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def(
            "m",
            "m",
            "r.sub == p.sub && keyMatch(r.obj, p.obj) && regexMatch(r.act, p.act)",
        );

        let file = FileAdapter::new("examples/basic_policy.csv");
        let mem = MemoryAdapter::default();
        let mut e = Enforcer::new(m, file).await.unwrap();
        // this should fail since FileAdapter has basically no add_policy
        assert!(e
            .adapter
            .add_policy(
                "p",
                "p",
                vec!["alice".into(), "data".into(), "read".into()]
            )
            .await
            .unwrap());
        e.set_adapter(mem).await.unwrap();
        // this passes since our MemoryAdapter has a working add_policy method
        assert!(e
            .adapter
            .add_policy(
                "p",
                "p",
                vec!["alice".into(), "data".into(), "read".into()]
            )
            .await
            .unwrap())
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_key_match_model_in_memory() {
        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def(
            "m",
            "m",
            "r.sub == p.sub && keyMatch(r.obj, p.obj) && regexMatch(r.act, p.act)",
        );

        let adapter = FileAdapter::new("examples/keymatch_policy.csv");
        let e = Enforcer::new(m, adapter).await.unwrap();
        assert!(e
            .enforce(("alice", "/alice_data/resource1", "GET"))
            .unwrap());
        assert!(e
            .enforce(("alice", "/alice_data/resource1", "POST"))
            .unwrap());
        assert!(e
            .enforce(("alice", "/alice_data/resource2", "GET"))
            .unwrap());
        assert!(!e
            .enforce(("alice", "/alice_data/resource2", "POST"))
            .unwrap());
        assert!(!e.enforce(("alice", "/bob_data/resource1", "GET")).unwrap());
        assert!(!e.enforce(("alice", "/bob_data/resource1", "POST")).unwrap());
        assert!(!e.enforce(("alice", "/bob_data/resource2", "GET")).unwrap());
        assert!(!e.enforce(("alice", "/bob_data/resource2", "POST")).unwrap());

        assert!(!e.enforce(("bob", "/alice_data/resource1", "GET")).unwrap());
        assert!(!e.enforce(("bob", "/alice_data/resource1", "POST")).unwrap());
        assert!(e.enforce(("bob", "/alice_data/resource2", "GET")).unwrap());
        assert!(!e.enforce(("bob", "/alice_data/resource2", "POST")).unwrap());
        assert!(!e.enforce(("bob", "/bob_data/resource1", "GET")).unwrap());
        assert!(e.enforce(("bob", "/bob_data/resource1", "POST")).unwrap());
        assert!(!e.enforce(("bob", "/bob_data/resource2", "GET")).unwrap());
        assert!(e.enforce(("bob", "/bob_data/resource2", "POST")).unwrap());

        assert!(e.enforce(("cathy", "/cathy_data", "GET")).unwrap());
        assert!(e.enforce(("cathy", "/cathy_data", "POST")).unwrap());
        assert!(!e.enforce(("cathy", "/cathy_data", "DELETE")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_enforce_with_context_deny_in_non_default_policy_type() {
        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act
r2 = sub, obj, act

[policy_definition]
p = sub, obj, act, eft
p2 = sub, obj, act, eft

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
e2 = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
m2 = r2.sub == p2.sub && r2.obj == p2.obj && r2.act == p2.act
"#,
        )
        .await
        .unwrap();
        let a = StringAdapter::new(
            r#"
p, alice, data1, read, allow
p, alice, data3, read, deny
p2, alice, data2, read, deny
p2, alice, data4, write, allow
"#,
        );
        let e = Enforcer::new(m, a).await.unwrap();

        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data3", "read")).unwrap());

        assert!(!e
            .enforce_with_context(
                crate::EnforceContext::new("2"),
                ("alice", "data2", "read")
            )
            .unwrap());
        assert!(e
            .enforce_with_context(
                crate::EnforceContext::new("2"),
                ("alice", "data4", "write")
            )
            .unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_subject_priority_in_non_default_policy_type() {
        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act
r2 = sub, obj, act

[policy_definition]
p = sub, obj, act, eft
p2 = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))
e2 = subjectPriority(p.eft) || deny

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
m2 = g(r2.sub, p2.sub) && r2.obj == p2.obj && r2.act == p2.act
"#,
        )
        .await
        .unwrap();
        let a = StringAdapter::new(
            r#"
p2, admin, data1, read, allow
p2, alice, data1, read, deny
g, alice, admin
"#,
        );
        let e = Enforcer::new(m, a).await.unwrap();

        assert!(!e
            .enforce_with_context(
                crate::EnforceContext::new("2"),
                ("alice", "data1", "read")
            )
            .unwrap());
        assert!(e
            .enforce_with_context(
                crate::EnforceContext::new("2"),
                ("admin", "data1", "read")
            )
            .unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_key_match_model_in_memory_deny() {
        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("e", "e", "!some(where (p.eft == deny))");
        m.add_def(
            "m",
            "m",
            "r.sub == p.sub && keyMatch(r.obj, p.obj) && regexMatch(r.act, p.act)",
        );

        let adapter = FileAdapter::new("examples/keymatch_policy.csv");
        let e = Enforcer::new(m, adapter).await.unwrap();
        assert!(e
            .enforce(("alice", "/alice_data/resource2", "POST"))
            .unwrap());
    }

    use crate::RbacApi;
    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_rbac_model_in_memory_indeterminate() {
        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("g", "g", "_, _");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def(
            "m",
            "m",
            "g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act",
        );

        let adapter = MemoryAdapter::default();
        let mut e = Enforcer::new(m, adapter).await.unwrap();
        e.add_permission_for_user(
            "alice",
            ["data1", "invalid"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();
        assert!(!e.enforce(("alice", "data1", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_rbac_model_in_memory() {
        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("g", "g", "_, _");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def(
            "m",
            "m",
            "g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act",
        );

        let adapter = MemoryAdapter::default();
        let mut e = Enforcer::new(m, adapter).await.unwrap();
        e.add_permission_for_user(
            "alice",
            ["data1", "read"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();
        e.add_permission_for_user(
            "bob",
            ["data2", "write"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();
        e.add_permission_for_user(
            "data2_admin",
            ["data2", "read"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();
        e.add_permission_for_user(
            "data2_admin",
            ["data2", "write"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();
        e.add_role_for_user("alice", "data2_admin", None)
            .await
            .unwrap();

        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());
        assert!(e.enforce(("alice", "data2", "read")).unwrap());
        assert!(e.enforce(("alice", "data2", "write")).unwrap());
        assert!(!e.enforce(("bob", "data1", "read")).unwrap());
        assert!(!e.enforce(("bob", "data1", "write")).unwrap());
        assert!(!e.enforce(("bob", "data2", "read")).unwrap());
        assert!(e.enforce(("bob", "data2", "write")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_not_used_rbac_model_in_memory() {
        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("g", "g", "_, _");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def(
            "m",
            "m",
            "g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act",
        );

        let adapter = MemoryAdapter::default();
        let mut e = Enforcer::new(m, adapter).await.unwrap();
        e.add_permission_for_user(
            "alice",
            ["data1", "read"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();
        e.add_permission_for_user(
            "bob",
            ["data2", "write"].iter().map(|s| s.to_string()).collect(),
        )
        .await
        .unwrap();

        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());
        assert!(!e.enforce(("alice", "data2", "read")).unwrap());
        assert!(!e.enforce(("alice", "data2", "write")).unwrap());
        assert!(!e.enforce(("bob", "data1", "read")).unwrap());
        assert!(!e.enforce(("bob", "data1", "write")).unwrap());
        assert!(!e.enforce(("bob", "data2", "read")).unwrap());
        assert!(e.enforce(("bob", "data2", "write")).unwrap());
    }

    #[cfg(feature = "ip")]
    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_ip_match_model() {
        let m = DefaultModel::from_file("examples/ipmatch_model.conf")
            .await
            .unwrap();

        let adapter = FileAdapter::new("examples/ipmatch_policy.csv");
        let e = Enforcer::new(m, adapter).await.unwrap();

        assert!(e.enforce(("192.168.2.123", "data1", "read")).unwrap());

        assert!(e.enforce(("10.0.0.5", "data2", "write")).unwrap());

        assert!(!e.enforce(("192.168.2.123", "data1", "write")).unwrap());
        assert!(!e.enforce(("192.168.2.123", "data2", "read")).unwrap());
        assert!(!e.enforce(("192.168.2.123", "data2", "write")).unwrap());

        assert!(!e.enforce(("192.168.0.123", "data1", "read")).unwrap());
        assert!(!e.enforce(("192.168.0.123", "data1", "write")).unwrap());
        assert!(!e.enforce(("192.168.0.123", "data2", "read")).unwrap());
        assert!(!e.enforce(("192.168.0.123", "data2", "write")).unwrap());

        assert!(!e.enforce(("10.0.0.5", "data1", "read")).unwrap());
        assert!(!e.enforce(("10.0.0.5", "data1", "write")).unwrap());
        assert!(!e.enforce(("10.0.0.5", "data2", "read")).unwrap());

        assert!(!e.enforce(("192.168.0.1", "data1", "read")).unwrap());
        assert!(!e.enforce(("192.168.0.1", "data1", "write")).unwrap());
        assert!(!e.enforce(("192.168.0.1", "data2", "read")).unwrap());
        assert!(!e.enforce(("192.168.0.1", "data2", "write")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_enable_auto_save() {
        let m = DefaultModel::from_file("examples/basic_model.conf")
            .await
            .unwrap();

        let adapter = FileAdapter::new("examples/basic_policy.csv");
        let mut e = Enforcer::new(m, adapter).await.unwrap();
        e.enable_auto_save(false);
        e.remove_policy(
            ["alice", "data1", "read"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        )
        .await
        .unwrap();
        e.load_policy().await.unwrap();

        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());
        assert!(!e.enforce(("alice", "data2", "read")).unwrap());
        assert!(!e.enforce(("alice", "data2", "write")).unwrap());
        assert!(!e.enforce(("bob", "data1", "read")).unwrap());
        assert!(!e.enforce(("bob", "data1", "write")).unwrap());
        assert!(!e.enforce(("bob", "data2", "read")).unwrap());
        assert!(e.enforce(("bob", "data2", "write")).unwrap());

        e.enable_auto_save(true);
        e.remove_policy(
            ["alice", "data1", "read"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        )
        .await
        .unwrap();
        e.load_policy().await.unwrap();
        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());
        assert!(!e.enforce(("alice", "data2", "read")).unwrap());
        assert!(!e.enforce(("alice", "data2", "write")).unwrap());
        assert!(!e.enforce(("bob", "data1", "read")).unwrap());
        assert!(!e.enforce(("bob", "data1", "write")).unwrap());
        assert!(!e.enforce(("bob", "data2", "read")).unwrap());
        assert!(e.enforce(("bob", "data2", "write")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_role_links() {
        let m = DefaultModel::from_file("examples/rbac_model.conf")
            .await
            .unwrap();

        let adapter = MemoryAdapter::default();
        let mut e = Enforcer::new(m, adapter).await.unwrap();
        e.enable_auto_build_role_links(false);
        e.build_role_links().unwrap();
        assert!(!e.enforce(("user501", "data9", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_get_and_set_model() {
        let m1 = DefaultModel::from_file("examples/basic_model.conf")
            .await
            .unwrap();
        let adapter1 = FileAdapter::new("examples/basic_policy.csv");
        let mut e = Enforcer::new(m1, adapter1).await.unwrap();

        assert!(!e.enforce(("root", "data1", "read")).unwrap());

        let m2 = DefaultModel::from_file("examples/basic_with_root_model.conf")
            .await
            .unwrap();
        let adapter2 = FileAdapter::new("examples/basic_policy.csv");
        let e2 = Enforcer::new(m2, adapter2).await.unwrap();

        e.model = e2.model;
        assert!(e.enforce(("root", "data1", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_get_and_set_adapter_in_mem() {
        let m1 = DefaultModel::from_file("examples/basic_model.conf")
            .await
            .unwrap();
        let adapter1 = FileAdapter::new("examples/basic_policy.csv");
        let mut e = Enforcer::new(m1, adapter1).await.unwrap();

        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());

        let m2 = DefaultModel::from_file("examples/basic_model.conf")
            .await
            .unwrap();
        let adapter2 = FileAdapter::new("examples/basic_inverse_policy.csv");
        let e2 = Enforcer::new(m2, adapter2).await.unwrap();

        e.adapter = e2.adapter;
        e.load_policy().await.unwrap();
        assert!(!e.enforce(("alice", "data1", "read")).unwrap());
        assert!(e.enforce(("alice", "data1", "write")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_keymatch_custom_model() {
        use crate::model::key_match;

        let m1 = DefaultModel::from_file("examples/keymatch_custom_model.conf")
            .await
            .unwrap();
        let adapter1 = FileAdapter::new("examples/keymatch_policy.csv");
        let mut e = Enforcer::new(m1, adapter1).await.unwrap();

        e.add_function(
            "keyMatchCustom",
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                let s1_str = s1.to_string();
                let s2_str = s2.to_string();
                key_match(&s1_str, &s2_str).into()
            }),
        );

        assert!(e.enforce(("alice", "/alice_data/123", "GET")).unwrap());
        assert!(e
            .enforce(("alice", "/alice_data/resource1", "POST"))
            .unwrap());

        assert!(e.enforce(("bob", "/alice_data/resource2", "GET")).unwrap());

        assert!(e.enforce(("bob", "/bob_data/resource1", "POST")).unwrap());

        assert!(e.enforce(("cathy", "/cathy_data", "GET")).unwrap());
        assert!(e.enforce(("cathy", "/cathy_data", "POST")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_filtered_file_adapter() {
        let adapter = FileAdapter::new_filtered_adapter(
            "examples/rbac_with_domains_policy.csv",
        );
        let mut e =
            Enforcer::new("examples/rbac_with_domains_model.conf", adapter)
                .await
                .unwrap();

        let filter = Filter {
            p: vec!["", "domain1"],
            g: vec!["", "", "domain1"],
        };

        e.load_filtered_policy(filter).await.unwrap();
        assert!(e.enforce(("alice", "domain1", "data1", "read")).unwrap());
        assert!(e.enforce(("alice", "domain1", "data1", "write")).unwrap());
        assert!(!e.enforce(("alice", "domain1", "data2", "read")).unwrap());
        assert!(!e.enforce(("alice", "domain1", "data2", "write")).unwrap());
        assert!(!e.enforce(("bob", "domain2", "data2", "read")).unwrap());
        assert!(!e.enforce(("bob", "domain2", "data2", "write")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_file_adapter_rejects_missing_policy_type() {
        let path = std::env::temp_dir()
            .join(format!("casbin_missing_ptype_{}.csv", std::process::id()))
            .to_string_lossy()
            .into_owned();
        std::fs::write(&path, "p, alice, data1, read\n").unwrap();

        let mut e = Enforcer::new(
            "examples/basic_model.conf",
            FileAdapter::new(path.clone()),
        )
        .await
        .unwrap();
        std::fs::write(&path, "p, carol, data3, read\n, bob, data2, write\n")
            .unwrap();
        let reloaded = e.load_policy().await;
        let filtered = e
            .load_filtered_policy(Filter {
                p: vec!["carol"],
                g: vec![],
            })
            .await;
        let created = Enforcer::new(
            "examples/basic_model.conf",
            FileAdapter::new(path.clone()),
        )
        .await;
        std::fs::remove_file(&path).unwrap();

        assert!(reloaded
            .unwrap_err()
            .to_string()
            .contains("missing policy type"));
        assert!(filtered.is_err());
        assert!(created.is_err());
        assert_eq!(
            e.get_policy(),
            vec![vec![
                "alice".to_owned(),
                "data1".to_owned(),
                "read".to_owned()
            ]]
        );
        assert!(e.enforce(("alice", "data1", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_file_adapter_round_trips_quoted_fields() {
        let path = std::env::temp_dir()
            .join(format!("casbin_quoted_{}.csv", std::process::id()))
            .to_string_lossy()
            .into_owned();
        std::fs::write(&path, "").unwrap();

        let mut e = Enforcer::new(
            "examples/basic_model.conf",
            FileAdapter::new(path.clone()),
        )
        .await
        .unwrap();
        let rule = vec![
            "alice, data".to_owned(),
            r#"data "1""#.to_owned(),
            "read".to_owned(),
        ];
        e.add_policy(rule.clone()).await.unwrap();
        let saved = e.save_policy().await;
        let loaded = match saved {
            Ok(()) => e.load_policy().await,
            Err(err) => Err(err),
        };
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        loaded.unwrap();
        assert_eq!(text, r#"p, "alice, data", "data ""1""", read"#);
        assert_eq!(e.get_policy(), vec![rule]);
        assert!(e.enforce(("alice, data", r#"data "1""#, "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_file_adapters_skip_byte_order_mark() {
        let path = std::env::temp_dir()
            .join(format!("casbin_bom_{}.csv", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let mut data = vec![0xEF, 0xBB, 0xBF];
        data.extend_from_slice(b"p, alice, data1, read\r\ng, bob, alice\r\n");
        std::fs::write(&path, data).unwrap();

        let adapter = FileAdapter::new(path.clone());
        let e = Enforcer::new("examples/rbac_model.conf", adapter).await;
        let adapter = FileAdapter::new_filtered_adapter(path.clone());
        let filtered = Enforcer::new("examples/rbac_model.conf", adapter).await;
        let mut filtered = filtered.unwrap();
        let res = filtered
            .load_filtered_policy(Filter {
                p: vec!["alice"],
                g: vec![],
            })
            .await;
        std::fs::remove_file(&path).unwrap();

        let e = e.unwrap();
        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(e.enforce(("bob", "data1", "read")).unwrap());
        res.unwrap();
        assert!(filtered.enforce(("alice", "data1", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_filtered_file_adapter_short_line() {
        let path = std::env::temp_dir()
            .join(format!("casbin_short_line_{}.csv", std::process::id()))
            .to_string_lossy()
            .into_owned();
        std::fs::write(&path, "p, alice, data1, read\np, bob\n").unwrap();

        let adapter = FileAdapter::new_filtered_adapter(path.clone());
        let mut e = Enforcer::new("examples/basic_model.conf", adapter)
            .await
            .unwrap();
        let res = e
            .load_filtered_policy(Filter {
                p: vec!["", "data1"],
                g: vec![],
            })
            .await;
        std::fs::remove_file(&path).unwrap();

        res.unwrap();
        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert_eq!(e.get_policy().len(), 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_grouping_role_managers_are_isolated() {
        use crate::RbacApi;

        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _
g2 = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
"#,
        )
        .await
        .unwrap();
        let adapter = StringAdapter::new(
            r#"
p, admin, data_group, write
g, alice, admin
g2, report1, data_group
g2, eve, admin
"#,
        );
        let mut e = Enforcer::new(m, adapter).await.unwrap();
        e.enable_auto_save(false);

        assert!(e.enforce(("alice", "report1", "write")).unwrap());
        assert!(!e.enforce(("eve", "data_group", "write")).unwrap());
        assert!(!e.has_role_for_user("eve", "admin", None));

        e.add_named_grouping_policy(
            "g2",
            vec!["mallory".to_owned(), "admin".to_owned()],
        )
        .await
        .unwrap();

        assert!(!e.enforce(("mallory", "data_group", "write")).unwrap());
        assert!(!e.has_role_for_user("mallory", "admin", None));
        assert!(e
            .get_named_role_manager("g2")
            .unwrap()
            .read()
            .has_link("mallory", "admin", None));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_set_role_manager() {
        let mut e = Enforcer::new(
            "examples/rbac_with_domains_model.conf",
            "examples/rbac_with_domains_policy.csv",
        )
        .await
        .unwrap();

        let new_rm = Arc::new(RwLock::new(DefaultRoleManager::new(10)));

        e.set_role_manager(new_rm).unwrap();

        assert!(e.enforce(("alice", "domain1", "data1", "read")).unwrap(),);
        assert!(e.enforce(("alice", "domain1", "data1", "write")).unwrap());
        assert!(e.enforce(("bob", "domain2", "data2", "read")).unwrap());
        assert!(e.enforce(("bob", "domain2", "data2", "write")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_policy_abac1() {
        use serde::Serialize;

        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub_rule, obj, act");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def(
            "m",
            "m",
            "eval(p.sub_rule) && r.obj == p.obj && r.act == p.act",
        );

        let a = MemoryAdapter::default();

        let mut e = Enforcer::new(m, a).await.unwrap();

        e.add_policy(
            vec!["r.sub.age > 18", "/data1", "read"]
                .into_iter()
                .map(|x| x.to_string())
                .collect(),
        )
        .await
        .unwrap();

        #[derive(Serialize, Hash)]
        pub struct Person<'a> {
            name: &'a str,
            age: u8,
        }

        assert!(!e
            .enforce((
                Person {
                    name: "alice",
                    age: 16
                },
                "/data1",
                "read"
            ))
            .unwrap());
        assert!(e
            .enforce((
                Person {
                    name: "bob",
                    age: 19
                },
                "/data1",
                "read"
            ))
            .unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_policy_abac2() {
        use serde::Serialize;

        let mut m = DefaultModel::default();
        m.add_def("r", "r", "sub, obj, act");
        m.add_def("p", "p", "sub, obj, act");
        m.add_def("e", "e", "some(where (p.eft == allow))");
        m.add_def("g", "g", "_, _");
        m.add_def(
            "m",
            "m",
            "(g(r.sub, p.sub) || eval(p.sub) == true) && r.act == p.act",
        );

        let a = MemoryAdapter::default();

        let mut e = Enforcer::new(m, a).await.unwrap();

        e.add_policy(
            vec![r#""admin""#, "post", "write"]
                .into_iter()
                .map(|x| x.to_string())
                .collect(),
        )
        .await
        .unwrap();

        e.add_policy(
            vec!["r.sub == r.obj.author", "post", "write"]
                .into_iter()
                .map(|x| x.to_string())
                .collect(),
        )
        .await
        .unwrap();

        e.add_grouping_policy(
            vec!["alice", r#""admin""#]
                .into_iter()
                .map(|x| x.to_string())
                .collect(),
        )
        .await
        .unwrap();

        #[derive(Serialize, Hash)]
        pub struct Post<'a> {
            author: &'a str,
        }

        assert!(e
            .enforce(("alice", Post { author: "bob" }, "write"))
            .unwrap());

        assert!(e.enforce(("bob", Post { author: "bob" }, "write")).unwrap());
    }

    #[cfg(feature = "explain")]
    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_enforce_ex() {
        use crate::adapter;

        let model = DefaultModel::from_file("examples/basic_model.conf")
            .await
            .unwrap();

        let adapter = adapter::FileAdapter::new("examples/basic_policy.csv");

        let e = Enforcer::new(model, adapter).await.unwrap();

        assert_eq!(
            e.enforce_ex(("alice", "data1", "read")).unwrap(),
            (
                true,
                vec![vec![
                    "alice".to_string(),
                    "data1".to_string(),
                    "read".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("alice", "data1", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("alice", "data2", "read")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("alice", "data2", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data1", "read")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data1", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data2", "read")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data2", "write")).unwrap(),
            (
                true,
                vec![vec![
                    "bob".to_string(),
                    "data2".to_string(),
                    "write".to_string()
                ]]
            )
        );

        let e = Enforcer::new(
            "examples/rbac_model.conf",
            "examples/rbac_policy.csv",
        )
        .await
        .unwrap();

        assert_eq!(
            e.enforce_ex(("alice", "data1", "read")).unwrap(),
            (
                true,
                vec![vec![
                    "alice".to_string(),
                    "data1".to_string(),
                    "read".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("alice", "data1", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("alice", "data2", "read")).unwrap(),
            (
                true,
                vec![vec![
                    "data2_admin".to_string(),
                    "data2".to_string(),
                    "read".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("alice", "data2", "write")).unwrap(),
            (
                true,
                vec![vec![
                    "data2_admin".to_string(),
                    "data2".to_string(),
                    "write".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("bob", "data1", "read")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data1", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data2", "read")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data2", "write")).unwrap(),
            (
                true,
                vec![vec![
                    "bob".to_string(),
                    "data2".to_string(),
                    "write".to_string()
                ]]
            )
        );

        let e = Enforcer::new(
            "examples/priority_model.conf",
            "examples/priority_policy.csv",
        )
        .await
        .unwrap();

        assert_eq!(
            e.enforce_ex(("alice", "data1", "read")).unwrap(),
            (
                true,
                vec![vec![
                    "alice".to_string(),
                    "data1".to_string(),
                    "read".to_string(),
                    "allow".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("alice", "data1", "write")).unwrap(),
            (
                false,
                vec![vec![
                    "data1_deny_group".to_string(),
                    "data1".to_string(),
                    "write".to_string(),
                    "deny".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("alice", "data2", "read")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("alice", "data2", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data1", "write")).unwrap(),
            (false, vec![])
        );
        assert_eq!(
            e.enforce_ex(("bob", "data2", "read")).unwrap(),
            (
                true,
                vec![vec![
                    "data2_allow_group".to_string(),
                    "data2".to_string(),
                    "read".to_string(),
                    "allow".to_string()
                ]]
            )
        );
        assert_eq!(
            e.enforce_ex(("bob", "data2", "write")).unwrap(),
            (
                false,
                vec![vec![
                    "bob".to_string(),
                    "data2".to_string(),
                    "write".to_string(),
                    "deny".to_string()
                ]]
            )
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_custom_function_with_dynamic_types() {
        use crate::prelude::*;

        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
"#,
        )
        .await
        .unwrap();

        let adapter = MemoryAdapter::default();
        let mut e = Enforcer::new(m, adapter).await.unwrap();

        // Test 1: Custom function that takes integer arguments
        e.add_function(
            "greaterThan",
            OperatorFunction::Arg2(|a: Dynamic, b: Dynamic| {
                // Dynamic can hold integers - extract and compare
                let a_int = a.as_int().unwrap_or(0);
                let b_int = b.as_int().unwrap_or(0);
                (a_int > b_int).into()
            }),
        );

        // Test 2: Custom function that works with booleans
        e.add_function(
            "customAnd",
            OperatorFunction::Arg2(|a: Dynamic, b: Dynamic| {
                // Dynamic can hold booleans - extract and perform logic
                let a_bool = a.as_bool().unwrap_or(false);
                let b_bool = b.as_bool().unwrap_or(false);
                (a_bool && b_bool).into()
            }),
        );

        // Test 3: Custom function that works with strings
        e.add_function(
            "stringContains",
            OperatorFunction::Arg2(|haystack: Dynamic, needle: Dynamic| {
                // Dynamic can hold strings - convert and check
                let haystack_str = haystack.to_string();
                let needle_str = needle.to_string();
                haystack_str.contains(&needle_str).into()
            }),
        );

        // Test 4: Custom function with 3 arguments
        e.add_function(
            "between",
            OperatorFunction::Arg3(
                |val: Dynamic, min: Dynamic, max: Dynamic| {
                    // Check if val is between min and max (inclusive)
                    let val_int = val.as_int().unwrap_or(0);
                    let min_int = min.as_int().unwrap_or(0);
                    let max_int = max.as_int().unwrap_or(0);
                    (val_int >= min_int && val_int <= max_int).into()
                },
            ),
        );

        // Verify that custom functions are registered without errors
        // In real usage, these would be called from policy matchers

        // Test basic enforcement still works with Dynamic-based functions
        e.add_policy(vec![
            "alice".to_owned(),
            "data1".to_owned(),
            "read".to_owned(),
        ])
        .await
        .unwrap();

        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());
        assert!(!e.enforce(("bob", "data1", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_custom_function_closure_captures_state() {
        use crate::prelude::*;
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};

        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.act == p.act && isOwner(r.sub, r.obj)
"#,
        )
        .await
        .unwrap();

        let owners: Arc<Mutex<HashSet<(String, String)>>> =
            Arc::new(Mutex::new(HashSet::new()));
        owners
            .lock()
            .unwrap()
            .insert(("alice".to_owned(), "doc1".to_owned()));

        let mut e = Enforcer::new(m, MemoryAdapter::default()).await.unwrap();
        let db = owners.clone();
        e.add_function(
            "isOwner",
            OperatorFunction::Arg2Closure(Arc::new(
                move |sub: Dynamic, obj: Dynamic| {
                    db.lock()
                        .unwrap()
                        .contains(&(sub.to_string(), obj.to_string()))
                        .into()
                },
            )),
        );
        e.add_policy(vec!["alice".to_owned(), "read".to_owned()])
            .await
            .unwrap();

        assert!(e.enforce(("alice", "doc1", "read")).unwrap());
        assert!(!e.enforce(("alice", "doc2", "read")).unwrap());

        owners
            .lock()
            .unwrap()
            .insert(("alice".to_owned(), "doc2".to_owned()));
        assert!(e.enforce(("alice", "doc2", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_clear_policy_clears_role_links() {
        let mut e = Enforcer::new(
            "examples/rbac_model.conf",
            "examples/rbac_policy.csv",
        )
        .await
        .unwrap();
        assert!(e.enforce(("alice", "data2", "read")).unwrap());

        e.enable_auto_save(false);
        e.clear_policy().await.unwrap();
        assert!(e.get_roles_for_user("alice", None).is_empty());

        e.add_policy(vec![
            "data2_admin".to_owned(),
            "data2".to_owned(),
            "read".to_owned(),
        ])
        .await
        .unwrap();
        assert!(!e.enforce(("alice", "data2", "read")).unwrap());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_invalid_pattern_in_matcher_returns_error() {
        use crate::prelude::*;

        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && regexMatch(r.obj, p.obj) && keyMatch2(r.act, p.act)
"#,
        )
        .await
        .unwrap();

        let mut e = Enforcer::new(m, MemoryAdapter::default()).await.unwrap();
        e.add_policy(vec![
            "alice".to_owned(),
            "data(".to_owned(),
            "read".to_owned(),
        ])
        .await
        .unwrap();
        assert!(e.enforce(("alice", "data1", "read")).is_err());

        e.remove_policy(vec![
            "alice".to_owned(),
            "data(".to_owned(),
            "read".to_owned(),
        ])
        .await
        .unwrap();
        e.add_policy(vec![
            "alice".to_owned(),
            "data1".to_owned(),
            "/read/[".to_owned(),
        ])
        .await
        .unwrap();
        assert!(e.enforce(("alice", "data1", "/read/[")).is_err());
    }

    #[cfg(all(feature = "ip", not(target_arch = "wasm32")))]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_invalid_ip_in_matcher_returns_error() {
        let e = Enforcer::new(
            "examples/ipmatch_model.conf",
            "examples/ipmatch_policy.csv",
        )
        .await
        .unwrap();

        assert!(e.enforce(("192.168.2.123", "data1", "read")).unwrap());
        assert!(e.enforce(("I am alice", "data1", "read")).is_err());
    }

    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_subject_priority_with_cyclic_roles() {
        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = subjectPriority(p.eft) || deny

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
"#,
        )
        .await
        .unwrap();

        let mut e = Enforcer::new(m, StringAdapter::new("")).await.unwrap();
        let err = e
            .set_adapter(StringAdapter::new(
                r#"
p, r1, data1, read, deny
p, alice, data1, read, allow
p, r3, data1, read, allow
g, alice, r1
g, r1, r2
g, r2, r1
g, r2, r3
"#,
            ))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cycle detected"));
        assert!(e.enforce(("alice", "data1", "read")).unwrap());
        assert!(!e.enforce(("r1", "data1", "read")).unwrap());

        let err = e
            .set_adapter(StringAdapter::new(
                r#"
p, a, data1, read, allow
p, b, data1, read, deny
g, a, b
g, b, a
"#,
            ))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cycle detected: "));
        assert!(e.enforce(("a", "data1", "read")).unwrap());
        assert!(e.enforce(("b", "data1", "read")).is_ok());

        e.set_detectors(vec![]);
        e.load_policy().await.unwrap();
        assert!(e.enforce(("a", "data1", "read")).unwrap());
    }

    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_matcher_changed_through_model_is_used() {
        let mut e = Enforcer::new(
            "examples/basic_model.conf",
            "examples/basic_policy.csv",
        )
        .await
        .unwrap();
        assert!(!e.enforce(("alice", "data1", "write")).unwrap());

        e.get_mut_model()
            .add_def("m", "m", "r.sub == p.sub && r.obj == p.obj");
        assert!(e.enforce(("alice", "data1", "write")).unwrap());
        assert!(!e.enforce(("alice", "data2", "write")).unwrap());

        e.get_mut_model().add_def(
            "m",
            "m2",
            "r.sub == p.sub && r.act == p.act",
        );
        assert!(e
            .enforce_with_context(
                crate::EnforceContext {
                    m_type: "m2".to_owned(),
                    ..crate::EnforceContext::new("")
                },
                ("alice", "data2", "read")
            )
            .unwrap());
    }

    #[cfg(feature = "explain")]
    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_enforce_ex_returns_every_matched_rule() {
        let m = DefaultModel::from_str(
            r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
"#,
        )
        .await
        .unwrap();
        let mut policy = String::new();
        for i in 0..30 {
            policy.push_str(&format!("p, u{}, data{}, read, allow\n", i, i));
            if i == 15 {
                policy.push_str("p, r2, data1, read, allow\n");
            }
        }
        policy.push_str(
            "p, alice, data1, read, allow\np, r1, data1, read, allow\n\
             p, bob, data1, read, allow\np, r1, data2, read, deny\n\
             p, alice, data2, read, allow\ng, alice, r1\ng, alice, r2\n",
        );
        let mut e =
            Enforcer::new(m, StringAdapter::new(&policy)).await.unwrap();
        let rule = |x: &str| -> Vec<String> {
            x.split(", ").map(String::from).collect()
        };

        for disabled in [false, true] {
            e.matcher_index.disabled = disabled;
            e.matcher_index
                .hits
                .store(0, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                e.enforce_ex(("alice", "data1", "read")).unwrap(),
                (
                    true,
                    vec![
                        rule("r2, data1, read, allow"),
                        rule("alice, data1, read, allow"),
                        rule("r1, data1, read, allow"),
                    ]
                )
            );
            assert_eq!(
                e.enforce_ex(("alice", "data2", "read")).unwrap(),
                (false, vec![rule("r1, data2, read, deny")])
            );
            assert_eq!(
                e.enforce_ex(("carol", "data1", "read")).unwrap(),
                (false, vec![])
            );
            assert_eq!(
                e.matcher_index
                    .hits
                    .load(std::sync::atomic::Ordering::Relaxed)
                    > 0,
                !disabled
            );
        }
    }

    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_default_detector_rejects_cyclic_roles() {
        let err = Enforcer::new(
            "examples/rbac_model.conf",
            "examples/rbac_with_cycle_policy.csv",
        )
        .await
        .err()
        .unwrap();
        assert!(err.to_string().contains(
            "cycle detected: alice -> data2_admin -> super_admin -> alice"
        ));

        let mut e = Enforcer::new(
            "examples/rbac_model.conf",
            "examples/rbac_policy.csv",
        )
        .await
        .unwrap();
        e.run_detections().unwrap();

        let err = e
            .set_adapter("examples/rbac_with_cycle_policy.csv")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cycle detected"));
        assert!(e.has_grouping_policy(vec![
            "super_admin".to_owned(),
            "alice".to_owned()
        ]));
        assert!(e.enforce(("alice", "data2", "write")).unwrap());
        assert!(e.run_detections().is_err());

        let filter = Filter {
            p: vec![],
            g: vec![],
        };
        e.load_filtered_policy(filter).await.unwrap();
        assert!(e.has_grouping_policy(vec![
            "super_admin".to_owned(),
            "alice".to_owned()
        ]));
    }

    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_run_detections_after_adding_a_cycle() {
        let mut e = Enforcer::new(
            "examples/rbac_model.conf",
            "examples/rbac_policy.csv",
        )
        .await
        .unwrap();
        e.add_grouping_policy(vec![
            "data2_admin".to_owned(),
            "alice".to_owned(),
        ])
        .await
        .unwrap();
        let err = e.run_detections().unwrap_err();
        assert!(err.to_string().contains("cycle detected"));

        let mut e = Enforcer::new(
            "examples/rbac_with_domains_model.conf",
            StringAdapter::new(
                "g, alice, admin, domain1
g, admin, alice, domain1
",
            ),
        )
        .await
        .unwrap();
        e.run_detections().unwrap();
        e.load_policy().await.unwrap();
    }

    #[cfg_attr(
        all(feature = "runtime-async-std", not(target_arch = "wasm32")),
        async_std::test
    )]
    #[cfg_attr(
        all(feature = "runtime-tokio", not(target_arch = "wasm32")),
        tokio::test
    )]
    async fn test_set_detectors() {
        struct DenyAll;
        impl crate::Detector for DenyAll {
            fn check(&self, _: &dyn RoleManager) -> Result<()> {
                Err(ModelError::Other("denied".to_owned()).into())
            }
        }

        let mut e = Enforcer::new("examples/rbac_model.conf", NullAdapter)
            .await
            .unwrap();
        e.set_detectors(vec![]);
        e.set_adapter("examples/rbac_with_cycle_policy.csv")
            .await
            .unwrap();

        e.set_detector(Box::new(DenyAll));
        let err = e.load_policy().await.unwrap_err();
        assert!(err.to_string().contains("denied"));

        e.set_detectors(vec![
            Box::new(crate::DefaultDetector),
            Box::new(DenyAll),
        ]);
        let err = e.run_detections().unwrap_err();
        assert!(err.to_string().contains("cycle detected"));
    }
}
