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
    model::{Assertion, AssertionMap},
    rbac::RoleManager,
};

use once_cell::sync::Lazy;
use parking_lot::RwLock;
use regex::Regex;
use rhai::{Dynamic, ImmutableString};

use std::{collections::HashMap, sync::Arc};

// The smallest policy that is filtered through the matcher index; scanning
// fewer rules costs less than finding the candidates.
pub(crate) const MIN_INDEXED_POLICY_SIZE: usize = 16;

static CALL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*(?:,\s*("[^"\\]*"|[A-Za-z0-9_]+)\s*)?\)$"#,
    )
    .unwrap()
});
static EQUAL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^([A-Za-z0-9_]+)\s*==\s*([A-Za-z0-9_]+)$").unwrap()
});

enum Domain {
    Request(usize),
    Literal(String),
}

// A conjunct of the matcher that can only be true for rules whose policy
// field holds one of a known set of names: g(r_x, p_y[, domain]) holds only
// for p_y in the roles linked to r_x, and r_x == p_y only for p_y equal to
// r_x.
struct Term {
    g_name: Option<String>,
    request_index: usize,
    policy_index: usize,
    domain: Option<Domain>,
}

struct Plan {
    m_key: String,
    r_key: String,
    p_key: String,
    source: String,
    terms: Option<Arc<Vec<Term>>>,
}

type Buckets = Arc<HashMap<String, Vec<usize>>>;
type Rules = Arc<Vec<Vec<String>>>;

struct PolicyIndex {
    p_key: String,
    len: usize,
    // None when a rule has the wrong number of fields.
    rules: Option<Rules>,
    fields: Vec<(usize, Buckets)>,
}

pub(crate) struct Candidates {
    pub(crate) rules: Rules,
    pub(crate) positions: Vec<usize>,
}

#[derive(Default)]
pub(crate) struct MatcherIndex {
    pub(crate) disabled: bool,
    plans: RwLock<Vec<Plan>>,
    policies: RwLock<Vec<PolicyIndex>>,
    #[cfg(test)]
    pub(crate) hits: std::sync::atomic::AtomicUsize,
}

impl MatcherIndex {
    pub(crate) fn reset(&mut self) {
        self.plans.get_mut().clear();
        self.policies.get_mut().clear();
    }

    // Returns, in policy order, the rules that the matcher can match for this
    // request, or None when every rule has to be evaluated.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn candidates(
        &self,
        m_key: &str,
        source: &str,
        r_ast: &Assertion,
        p_ast: &Assertion,
        g_asts: Option<&AssertionMap>,
        functions: &HashMap<String, crate::model::OperatorFunction>,
        rm_map: &HashMap<String, Arc<RwLock<dyn RoleManager>>>,
        rvals: &[Dynamic],
    ) -> Option<Candidates> {
        let terms =
            self.plan(m_key, source, r_ast, p_ast, g_asts, functions)?;

        let mut best: Option<(Rules, Buckets, Vec<String>)> = None;
        let mut best_count = 0;
        for term in terms.iter() {
            // A term that cannot be checked here may fail on the rules
            // outside its candidates, so the terms after it are not used.
            let name = match string_value(rvals, term.request_index) {
                Some(name) => name,
                None => break,
            };
            let names = match &term.g_name {
                None => vec![name.to_string()],
                Some(g_name) => {
                    let domain = match &term.domain {
                        None => None,
                        Some(Domain::Literal(domain)) => {
                            Some(ImmutableString::from(domain.as_str()))
                        }
                        Some(Domain::Request(i)) => {
                            match string_value(rvals, *i) {
                                Some(domain) => Some(domain),
                                None => break,
                            }
                        }
                    };
                    let rm = match rm_map.get(g_name) {
                        Some(rm) => rm,
                        None => break,
                    };
                    match rm.read().get_linked_roles(
                        name.as_str(),
                        domain.as_ref().map(|x| x.as_str()),
                    ) {
                        Some(names) => names,
                        None => continue,
                    }
                }
            };

            let (rules, buckets) = self.buckets(p_ast, term.policy_index)?;
            let count: usize = names
                .iter()
                .map(|n| buckets.get(n).map_or(0, Vec::len))
                .sum();
            if best.is_none() || count < best_count {
                best = Some((rules, buckets, names));
                best_count = count;
            }
            if count == 0 {
                break;
            }
        }

        let (rules, buckets, names) = best?;
        let lists: Vec<&Vec<usize>> =
            names.iter().filter_map(|n| buckets.get(n)).collect();
        let positions = if lists.len() == 1 {
            lists[0].clone()
        } else {
            let mut positions: Vec<usize> =
                lists.into_iter().flatten().copied().collect();
            positions.sort_unstable();
            positions
        };

        #[cfg(test)]
        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        Some(Candidates { rules, positions })
    }

    fn plan(
        &self,
        m_key: &str,
        source: &str,
        r_ast: &Assertion,
        p_ast: &Assertion,
        g_asts: Option<&AssertionMap>,
        functions: &HashMap<String, crate::model::OperatorFunction>,
    ) -> Option<Arc<Vec<Term>>> {
        let matches = |plan: &Plan| {
            plan.m_key == m_key
                && plan.r_key == r_ast.key
                && plan.p_key == p_ast.key
                && plan.source == source
        };
        if let Some(plan) = self.plans.read().iter().find(|x| matches(x)) {
            return plan.terms.clone();
        }

        let role_token_count = |name: &str| {
            if functions.contains_key(name) {
                return None;
            }
            g_asts
                .and_then(|asts| asts.get(name))
                .map(Assertion::role_token_count)
        };
        let terms =
            analyze(source, &r_ast.tokens, &p_ast.tokens, role_token_count)
                .map(Arc::new);

        let mut plans = self.plans.write();
        plans.retain(|plan| {
            plan.m_key != m_key
                || plan.r_key != r_ast.key
                || plan.p_key != p_ast.key
        });
        plans.push(Plan {
            m_key: m_key.to_owned(),
            r_key: r_ast.key.clone(),
            p_key: p_ast.key.clone(),
            source: source.to_owned(),
            terms: terms.clone(),
        });
        terms
    }

    // Returns the policy rules and the positions of the rules holding each
    // value of the field, or None when a rule has the wrong number of fields.
    fn buckets(
        &self,
        p_ast: &Assertion,
        field: usize,
    ) -> Option<(Rules, Buckets)> {
        let len = p_ast.policy.len();
        let find = |indexes: &[PolicyIndex]| {
            indexes
                .iter()
                .position(|x| x.p_key == p_ast.key && x.len == len)
        };

        {
            let indexes = self.policies.read();
            if let Some(i) = find(&indexes) {
                let rules = indexes[i].rules.as_ref()?;
                if let Some((_, buckets)) =
                    indexes[i].fields.iter().find(|(f, _)| *f == field)
                {
                    return Some((Arc::clone(rules), Arc::clone(buckets)));
                }
            }
        }

        let mut indexes = self.policies.write();
        let i = match find(&indexes) {
            Some(i) => i,
            None => {
                indexes.retain(|x| x.p_key != p_ast.key);
                let size = p_ast.tokens.len();
                let rules = if p_ast.policy.iter().all(|x| x.len() == size) {
                    Some(Arc::new(p_ast.policy.iter().cloned().collect()))
                } else {
                    None
                };
                indexes.push(PolicyIndex {
                    p_key: p_ast.key.clone(),
                    len,
                    rules,
                    fields: vec![],
                });
                indexes.len() - 1
            }
        };

        let index = &mut indexes[i];
        let rules = Arc::clone(index.rules.as_ref()?);
        if let Some((_, buckets)) =
            index.fields.iter().find(|(f, _)| *f == field)
        {
            return Some((rules, Arc::clone(buckets)));
        }

        let mut buckets: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, rule) in rules.iter().enumerate() {
            buckets.entry(rule[field].clone()).or_default().push(i);
        }
        let buckets = Arc::new(buckets);
        index.fields.push((field, Arc::clone(&buckets)));
        Some((rules, buckets))
    }
}

fn string_value(rvals: &[Dynamic], i: usize) -> Option<ImmutableString> {
    rvals.get(i)?.clone().into_immutable_string().ok()
}

// Returns the terms the matcher index can use, in the order the matcher
// evaluates them. Only the conjuncts before the first one that is not a term
// are used, so that skipping a rule never skips an evaluation that could fail
// or return something other than false.
fn analyze(
    source: &str,
    r_tokens: &[String],
    p_tokens: &[String],
    role_token_count: impl Fn(&str) -> Option<usize>,
) -> Option<Vec<Term>> {
    let position =
        |tokens: &[String], token: &str| tokens.iter().position(|x| x == token);

    let mut terms = vec![];
    for conjunct in flatten_conjuncts(source)? {
        let term = if let Some(m) = CALL_RE.captures(&conjunct) {
            let arity = if m.get(4).is_some() { 3 } else { 2 };
            if role_token_count(&m[1]) != Some(arity) {
                break;
            }
            let domain = match m.get(4).map(|x| x.as_str()) {
                None => None,
                Some(literal) if literal.starts_with('"') => Some(
                    Domain::Literal(literal[1..literal.len() - 1].to_owned()),
                ),
                Some(token) => match position(r_tokens, token) {
                    Some(i) => Some(Domain::Request(i)),
                    None => break,
                },
            };
            position(r_tokens, &m[2])
                .zip(position(p_tokens, &m[3]))
                .map(|(request_index, policy_index)| Term {
                    g_name: Some(m[1].to_owned()),
                    request_index,
                    policy_index,
                    domain,
                })
        } else if let Some(m) = EQUAL_RE.captures(&conjunct) {
            position(r_tokens, &m[1])
                .zip(position(p_tokens, &m[2]))
                .or_else(|| {
                    position(r_tokens, &m[2]).zip(position(p_tokens, &m[1]))
                })
                .map(|(request_index, policy_index)| Term {
                    g_name: None,
                    request_index,
                    policy_index,
                    domain: None,
                })
        } else {
            None
        };

        match term {
            Some(term) => terms.push(term),
            None => break,
        }
    }

    if terms.is_empty() {
        None
    } else {
        Some(terms)
    }
}

// Returns the operands of the top-level && operators in evaluation order,
// also splitting operands that are themselves conjunctions in parentheses.
fn flatten_conjuncts(s: &str) -> Option<Vec<String>> {
    let mut res = vec![];
    for conjunct in split_top_level_conjuncts(s)? {
        let inner = trim_outer_parentheses(conjunct);
        match (inner.len() != conjunct.len())
            .then(|| flatten_conjuncts(inner))
            .flatten()
        {
            Some(split) => res.extend(split),
            None => res.push(inner.to_owned()),
        }
    }
    Some(res)
}

// Splits s at the && operators outside brackets and string literals. It
// returns None when an operator with a lower precedence than && or anything
// other than an expression appears at the top level.
fn split_top_level_conjuncts(s: &str) -> Option<Vec<&str>> {
    let bytes = s.as_bytes();
    let mut conjuncts = vec![];
    let mut depth = 0_usize;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();
        match c {
            b'"' | b'\'' | b'`' => {
                let end = literal_end(bytes, i)?;
                if c == b'`' && s[i..end].contains("${") {
                    return None;
                }
                i = end;
                continue;
            }
            b'(' | b'[' => depth += 1,
            b'{' if depth > 0 => depth += 1,
            b')' | b']' | b'}' => depth = depth.checked_sub(1)?,
            b'/' if matches!(next, Some(b'/') | Some(b'*')) => return None,
            _ if depth > 0 => {}
            b'&' if next == Some(b'&') => {
                conjuncts.push(s[start..i].trim());
                i += 1;
                start = i + 1;
            }
            b'=' => {
                let prev = i.checked_sub(1).map(|j| bytes[j]);
                if next == Some(b'=') {
                    i += 1;
                } else if !matches!(prev, Some(b'!' | b'<' | b'>')) {
                    return None;
                }
            }
            b'&' | b'|' | b'^' | b'?' | b':' | b';' | b'{' => return None,
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    conjuncts.push(s[start..].trim());
    Some(conjuncts)
}

// Returns the index just past the literal that opens at bytes[i], or None
// when it is not closed.
fn literal_end(bytes: &[u8], i: usize) -> Option<usize> {
    let quote = bytes[i];
    let mut j = i + 1;
    while j < bytes.len() && bytes[j] != quote {
        if bytes[j] == b'\\' && quote != b'`' {
            j += 1;
        }
        j += 1;
    }
    (j < bytes.len()).then_some(j + 1)
}

// Removes parentheses that enclose the whole expression.
fn trim_outer_parentheses(mut s: &str) -> &str {
    'outer: while s.len() >= 2 && s.starts_with('(') && s.ends_with(')') {
        let bytes = s.as_bytes();
        let mut depth = 0;
        let mut i = 0;
        while i < bytes.len() - 1 {
            match bytes[i] {
                b'"' | b'\'' | b'`' => match literal_end(bytes, i) {
                    Some(end) => i = end - 1,
                    None => break 'outer,
                },
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break 'outer;
            }
            i += 1;
        }
        s = s[1..s.len() - 1].trim();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::key_match, prelude::*};
    use std::sync::atomic::Ordering;

    const REQUEST: &str = r#"
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _
"#;

    const DOMAINS: &str = r#"
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act, eft

[role_definition]
g = _, _, _
"#;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn pick(&mut self, prefix: &str, n: usize) -> String {
            format!("{}{}", prefix, self.next(n))
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Plain,
        Domains,
        DomainPattern,
        Pattern,
        SubjectPriority,
    }

    async fn check_seed(model: &str, kind: Kind, indexed: bool, seed: u64) {
        let m = DefaultModel::from_str(model).await.unwrap();
        let mut e = Enforcer::new(m, MemoryAdapter::default()).await.unwrap();
        if kind == Kind::Pattern {
            e.get_role_manager()
                .write()
                .matching_fn(Some(key_match), None);
        }
        let domains = matches!(kind, Kind::Domains | Kind::DomainPattern);

        let mut rng = Rng(seed * 7919 + 1);
        let subject = |rng: &mut Rng| {
            if kind == Kind::Pattern && rng.next(5) == 0 {
                "r*".to_owned()
            } else if rng.next(2) == 0 {
                rng.pick("u", 30)
            } else {
                rng.pick("r", 20)
            }
        };
        let domain = |rng: &mut Rng| {
            if kind == Kind::DomainPattern && rng.next(4) == 0 {
                "*".to_owned()
            } else {
                rng.pick("d", 3)
            }
        };
        let effects = ["allow", "allow", "allow", "deny", "unknown"];
        let acts = ["read", "write", "read|write", "read("];

        let mut rules = vec![];
        for _ in 0..300 {
            let rule = if domains {
                vec![
                    subject(&mut rng),
                    domain(&mut rng),
                    rng.pick("o", 10),
                    acts[rng.next(2)].to_owned(),
                    effects[rng.next(5)].to_owned(),
                ]
            } else {
                let obj = if rng.next(4) == 0 {
                    format!("/{}/*", rng.pick("o", 10))
                } else {
                    rng.pick("o", 10)
                };
                let act = if rng.next(50) == 0 { 3 } else { rng.next(3) };
                vec![
                    subject(&mut rng),
                    obj,
                    acts[act].to_owned(),
                    effects[rng.next(5)].to_owned(),
                ]
            };
            e.add_policy(rule.clone()).await.unwrap();
            rules.push(rule);
        }

        let mut links = vec![];
        for _ in 0..120 {
            let mut link = vec![subject(&mut rng), rng.pick("r", 20)];
            if kind == Kind::SubjectPriority {
                // Keep the role graph acyclic: subject_hierarchy does not
                // terminate in reasonable time on cycles.
                let parent = rng.next(20);
                link[1] = format!("r{}", parent);
                if link[0].starts_with('r') {
                    link[0] = rng.pick("u", 30);
                }
            }
            if domains {
                link.push(domain(&mut rng));
            }
            e.add_grouping_policy(link.clone()).await.unwrap();
            links.push(link);
        }
        if !domains {
            for _ in 0..20 {
                let link = vec![rng.pick("o", 10), rng.pick("o", 10)];
                e.add_named_grouping_policy("g2", link).await.unwrap();
            }
        }
        if kind == Kind::SubjectPriority {
            e.load_policy().await.unwrap();
        }

        e.matcher_index.hits.store(0, Ordering::Relaxed);
        for _ in 0..100 {
            let obj = if rng.next(3) == 0 {
                format!("/{}/x", rng.pick("o", 10))
            } else {
                rng.pick("o", 10)
            };
            let mut request: Vec<Dynamic> = if domains {
                vec![
                    subject(&mut rng).into(),
                    rng.pick("d", 3).into(),
                    obj.into(),
                    acts[rng.next(2)].into(),
                ]
            } else {
                vec![
                    subject(&mut rng).into(),
                    obj.into(),
                    acts[rng.next(2)].into(),
                ]
            };
            match rng.next(20) {
                0 | 1 => request[0] = "nobody".into(),
                2 => request[0] = Dynamic::from(7_i32),
                _ => {}
            }

            e.matcher_index.disabled = true;
            let want = e.private_enforce(&request).map_err(|x| x.to_string());
            e.matcher_index.disabled = false;
            let got = e.private_enforce(&request).map_err(|x| x.to_string());
            assert_eq!(want, got, "seed {}, request {:?}", seed, request);

            if rng.next(10) == 0 {
                let link = links[rng.next(links.len())].clone();
                e.remove_grouping_policy(link).await.unwrap();
            }
            if rng.next(10) == 0 {
                let rule = rules[rng.next(rules.len())].clone();
                e.remove_policy(rule).await.unwrap();
            }
            if rng.next(10) == 0 {
                let rule = rules[rng.next(rules.len())].clone();
                e.add_policy(rule).await.unwrap();
            }
        }

        let hits = e.matcher_index.hits.load(Ordering::Relaxed);
        assert_eq!(indexed, hits > 0, "seed {}, {} indexed", seed, hits);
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
    async fn test_matcher_index_matches_full_scan() {
        let allow = "some(where (p.eft == allow))";
        let allow_and_deny =
            "some(where (p.eft == allow)) && !some(where (p.eft == deny))";
        let deny = "!some(where (p.eft == deny))";
        let rbac = "g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act";
        let cases = [
            ("rbac", Kind::Plain, true, allow, rbac),
            ("deny", Kind::Plain, true, allow_and_deny, rbac),
            ("deny-override", Kind::Plain, true, deny, rbac),
            (
                "priority",
                Kind::Plain,
                true,
                "priority(p.eft) || deny",
                rbac,
            ),
            (
                "subject-priority",
                Kind::SubjectPriority,
                true,
                "subjectPriority(p.eft) || deny",
                rbac,
            ),
            (
                "resource-roles",
                Kind::Plain,
                true,
                allow_and_deny,
                "g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act",
            ),
            (
                "keymatch",
                Kind::Plain,
                true,
                allow,
                "(g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && \
                 regexMatch(r.act, p.act)",
            ),
            (
                "equality",
                Kind::Plain,
                true,
                allow_and_deny,
                "p.sub == r.sub && r.obj == p.obj && r.act == p.act",
            ),
            (
                "disjunction",
                Kind::Plain,
                false,
                allow,
                r#"g(r.sub, p.sub) && r.obj == p.obj || r.sub == "u1""#,
            ),
            (
                "not-leading",
                Kind::Plain,
                false,
                allow,
                "regexMatch(r.act, p.act) && g(r.sub, p.sub) && r.obj == p.obj",
            ),
            (
                "pattern",
                Kind::Pattern,
                false,
                allow,
                "g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act",
            ),
            (
                "domains",
                Kind::Domains,
                true,
                allow_and_deny,
                "g(r.sub, p.sub, r.dom) && r.dom == p.dom && \
                 r.obj == p.obj && r.act == p.act",
            ),
            (
                "domain-pattern",
                Kind::DomainPattern,
                true,
                allow_and_deny,
                "g(r.sub, p.sub, r.dom) && keyMatch(r.dom, p.dom) && \
                 r.obj == p.obj && r.act == p.act",
            ),
        ];

        for (name, kind, indexed, effect, matcher) in cases {
            let definitions =
                if matches!(kind, Kind::Domains | Kind::DomainPattern) {
                    DOMAINS
                } else {
                    REQUEST
                };
            let model = format!(
                "{}\n[policy_effect]\ne = {}\n\n[matchers]\nm = {}\n",
                definitions, effect, matcher
            );
            for seed in 0..3 {
                let t = std::time::Instant::now();
                check_seed(&model, kind, indexed, seed).await;
                println!("{} seed {} {:?}", name, seed, t.elapsed());
            }
        }
    }

    #[test]
    fn test_split_top_level_conjuncts() {
        let cases: [(&str, Option<Vec<&str>>); 9] = [
            (
                "g(r_sub, p_sub) && r_obj == p_obj",
                Some(vec!["g(r_sub, p_sub)", "r_obj == p_obj"]),
            ),
            (
                r#"(a && b) && keyMatch(r_obj, "x&&y")"#,
                Some(vec!["(a && b)", r#"keyMatch(r_obj, "x&&y")"#]),
            ),
            (r#""a"&&b"#, Some(vec![r#""a""#, "b"])),
            ("a != b && c >= d", Some(vec!["a != b", "c >= d"])),
            ("a && b || c", None),
            ("a && b | c", None),
            ("a & b && c", None),
            ("if a { b } else { c } && d", None),
            (r#"a && "x||y""#, Some(vec!["a", r#""x||y""#])),
        ];
        for (s, want) in cases {
            assert_eq!(split_top_level_conjuncts(s), want, "{}", s);
        }

        assert_eq!(
            flatten_conjuncts("((a && b) && (c)) && d"),
            Some(
                vec!["a", "b", "c", "d"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
        assert_eq!(trim_outer_parentheses("(a) && (b)"), "(a) && (b)");
        assert_eq!(trim_outer_parentheses(r#"(f(")"))"#), r#"f(")")"#);
    }
}
