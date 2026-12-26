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

#[cfg(all(feature = "runtime-async-std", feature = "ip"))]
use async_std::net::IpAddr;

#[cfg(all(feature = "runtime-tokio", feature = "ip"))]
use std::net::IpAddr;

#[cfg(feature = "glob")]
use globset::GlobBuilder;
#[cfg(feature = "ip")]
use ip_network::IpNetwork;
use once_cell::sync::Lazy;
use regex::Regex;
use rhai::{Dynamic, Engine, EvalAltResult};

static MAT_B: Lazy<Regex> = Lazy::new(|| Regex::new(r":[^/]*").unwrap());
static MAT_P: Lazy<Regex> = Lazy::new(|| Regex::new(r"\{[^/]*\}").unwrap());
static MAT_COLON_PARAM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r":[^/]+").unwrap());
static MAT_BRACE_PARAM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\{[^/]+?\}").unwrap());

const REGEX_CACHE_LIMIT: usize = 1024;

thread_local! {
    static REGEX_CACHE: RefCell<HashMap<String, Regex>> =
        RefCell::new(HashMap::new());
}

use std::{borrow::Cow, cell::RefCell, collections::HashMap, sync::Arc};

// The patterns come from policies, so the same few are compiled over and over.
// Compiled ones are kept per thread, and the cache is emptied when it is full.
fn with_regex<R>(
    pattern: &str,
    f: impl FnOnce(&Regex) -> R,
) -> Result<R, regex::Error> {
    REGEX_CACHE.with(|cache| match cache.try_borrow_mut() {
        Ok(mut cache) => {
            if !cache.contains_key(pattern) {
                let re = Regex::new(pattern)?;
                if cache.len() >= REGEX_CACHE_LIMIT {
                    cache.clear();
                }
                cache.insert(pattern.to_owned(), re);
            }
            Ok(f(&cache[pattern]))
        }
        Err(_) => Ok(f(&Regex::new(pattern)?)),
    })
}

/// Represents a custom operator function that can be registered with Casbin.
///
/// Custom functions accept Rhai's `Dynamic` type, which can hold any value:
/// - Strings (as `ImmutableString`)
/// - Integers (i32 or i64)
/// - Booleans
/// - Floats (f32 or f64)
/// - Arrays
/// - Maps
/// - And more...
///
/// This allows for flexible custom functions that can work with different types.
///
/// # Example
///
/// ```rust,ignore
/// use casbin::{CoreApi, OperatorFunction};
/// use rhai::Dynamic;
///
/// // Function that works with integers
/// let int_fn = OperatorFunction::Arg2(|a: Dynamic, b: Dynamic| {
///     let a_int = a.as_int().unwrap_or(0);
///     let b_int = b.as_int().unwrap_or(0);
///     (a_int > b_int).into()
/// });
///
/// // Function that works with strings
/// let str_fn = OperatorFunction::Arg2(|a: Dynamic, b: Dynamic| {
///     use casbin::model::function_map::dynamic_to_str;
///     let a_str = dynamic_to_str(&a);
///     let b_str = dynamic_to_str(&b);
///     a_str.contains(b_str.as_ref()).into()
/// });
/// ```
///
/// The `ArgN` variants take plain function pointers. Use the `ArgNClosure`
/// variants when the function needs to capture state, such as a database
/// connection pool:
///
/// ```rust,ignore
/// use std::sync::Arc;
///
/// let pool = pool.clone();
/// let has_storages = OperatorFunction::Arg1Closure(Arc::new(move |id: Dynamic| {
///     let id = id.as_int().unwrap_or(0);
///     product_has_storages(&pool, id).into()
/// }));
/// ```
#[derive(Clone)]
pub enum OperatorFunction {
    Arg0(fn() -> Dynamic),
    Arg1(fn(Dynamic) -> Dynamic),
    Arg2(fn(Dynamic, Dynamic) -> Dynamic),
    Arg3(fn(Dynamic, Dynamic, Dynamic) -> Dynamic),
    Arg4(fn(Dynamic, Dynamic, Dynamic, Dynamic) -> Dynamic),
    Arg5(fn(Dynamic, Dynamic, Dynamic, Dynamic, Dynamic) -> Dynamic),
    Arg6(fn(Dynamic, Dynamic, Dynamic, Dynamic, Dynamic, Dynamic) -> Dynamic),
    Arg0Closure(Arc<dyn Fn() -> Dynamic + Send + Sync>),
    Arg1Closure(Arc<dyn Fn(Dynamic) -> Dynamic + Send + Sync>),
    Arg2Closure(Arc<dyn Fn(Dynamic, Dynamic) -> Dynamic + Send + Sync>),
    Arg3Closure(
        Arc<dyn Fn(Dynamic, Dynamic, Dynamic) -> Dynamic + Send + Sync>,
    ),
    Arg4Closure(
        Arc<
            dyn Fn(Dynamic, Dynamic, Dynamic, Dynamic) -> Dynamic + Send + Sync,
        >,
    ),
    Arg5Closure(
        Arc<
            dyn Fn(Dynamic, Dynamic, Dynamic, Dynamic, Dynamic) -> Dynamic
                + Send
                + Sync,
        >,
    ),
    #[allow(clippy::type_complexity)]
    Arg6Closure(
        Arc<
            dyn Fn(
                    Dynamic,
                    Dynamic,
                    Dynamic,
                    Dynamic,
                    Dynamic,
                    Dynamic,
                ) -> Dynamic
                + Send
                + Sync,
        >,
    ),
}

pub struct FunctionMap {
    pub(crate) fm: HashMap<String, OperatorFunction>,
}

impl Default for FunctionMap {
    fn default() -> FunctionMap {
        let mut fm: HashMap<String, OperatorFunction> = HashMap::new();
        fm.insert(
            "keyMatch".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                key_match(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );
        fm.insert(
            "keyGet".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                key_get(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );
        fm.insert(
            "keyMatch2".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                key_match2(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );
        fm.insert(
            "keyGet2".to_owned(),
            OperatorFunction::Arg3(|s1: Dynamic, s2: Dynamic, s3: Dynamic| {
                key_get2(
                    &dynamic_to_str(&s1),
                    &dynamic_to_str(&s2),
                    &dynamic_to_str(&s3),
                )
                .into()
            }),
        );
        fm.insert(
            "keyMatch3".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                key_match3(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );
        fm.insert(
            "keyGet3".to_owned(),
            OperatorFunction::Arg3(|s1: Dynamic, s2: Dynamic, s3: Dynamic| {
                key_get3(
                    &dynamic_to_str(&s1),
                    &dynamic_to_str(&s2),
                    &dynamic_to_str(&s3),
                )
                .into()
            }),
        );
        fm.insert(
            "keyMatch4".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                key_match4(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );
        fm.insert(
            "keyMatch5".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                key_match5(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );
        fm.insert(
            "regexMatch".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                regex_match(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );

        #[cfg(feature = "glob")]
        fm.insert(
            "globMatch".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                glob_match(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );

        #[cfg(feature = "ip")]
        fm.insert(
            "ipMatch".to_owned(),
            OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
                ip_match(&dynamic_to_str(&s1), &dynamic_to_str(&s2)).into()
            }),
        );

        FunctionMap { fm }
    }
}

impl FunctionMap {
    #[inline]
    pub fn add_function(&mut self, fname: &str, f: OperatorFunction) {
        self.fm.insert(fname.to_owned(), f);
    }

    #[inline]
    pub fn get_functions(
        &self,
    ) -> impl Iterator<Item = (&String, &OperatorFunction)> {
        self.fm.iter()
    }
}

/// Helper function to convert Dynamic to string reference
///
/// This is useful for custom functions that need string arguments.
/// The function accepts Rhai's Dynamic type and converts it to a string.
///
/// # Example
///
/// ```rust,ignore
/// use casbin::{CoreApi, OperatorFunction, Enforcer};
/// use casbin::model::function_map::dynamic_to_str;
/// use rhai::Dynamic;
///
/// // Create a custom function that takes Dynamic arguments
/// let custom_fn = OperatorFunction::Arg2(|s1: Dynamic, s2: Dynamic| {
///     let str1 = dynamic_to_str(&s1);
///     let str2 = dynamic_to_str(&s2);
///     // Your custom logic here
///     (str1 == str2).into()
/// });
/// ```
pub fn dynamic_to_str(d: &Dynamic) -> Cow<'_, str> {
    if d.is_string() {
        match d.clone().into_immutable_string() {
            Ok(s) => Cow::Owned(s.to_string()),
            Err(_) => Cow::Owned(d.to_string()),
        }
    } else {
        Cow::Owned(d.to_string())
    }
}

/// key_match determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain *  
/// For example, "/foo/bar" matches "/foo/*"
pub fn key_match(key1: &str, key2: &str) -> bool {
    if let Some(i) = key2.find('*') {
        key1.starts_with(&key2[..i])
    } else {
        key1 == key2
    }
}

/// key_get returns the matched part  
/// For example, "/foo/bar/foo" matches "/foo/*"  
/// "bar/foo" will be returned.
pub fn key_get(key1: &str, key2: &str) -> String {
    if let Some(i) = key2.find('*') {
        if key1.len() > i && key1.starts_with(&key2[..i]) {
            return key1[i..].to_string();
        }
    }
    "".to_string()
}

/// key_match2 determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *
/// For example, "/foo/bar" matches "/foo/*", "/resource1" matches "/:resource"
pub fn key_match2(key1: &str, key2: &str) -> bool {
    try_key_match2(key1, key2).unwrap_or(false)
}

fn try_key_match2(key1: &str, key2: &str) -> Result<bool, String> {
    let mut key2: Cow<str> = if key2.contains("/*") {
        key2.replace("/*", "/.*").into()
    } else {
        key2.into()
    };

    key2 = MAT_B.replace_all(&key2, "[^/]+").to_string().into();

    try_regex_match(key1, &format!("^{}$", key2))
}

/// key_get2 returns value matched pattern
/// For example, "/resource1" matches "/:resource"
/// if the pathVar == "resource", then "resource1" will be returned.
pub fn key_get2(key1: &str, key2: &str, path_var: &str) -> String {
    try_key_get2(key1, key2, path_var).unwrap_or_default()
}

fn try_key_get2(
    key1: &str,
    key2: &str,
    path_var: &str,
) -> Result<String, String> {
    let key2: Cow<str> = if key2.contains("/*") {
        key2.replace("/*", "/.*").into()
    } else {
        key2.into()
    };

    let mut tokens = Vec::new();
    let pattern =
        MAT_COLON_PARAM.replace_all(&key2, |caps: &regex::Captures| {
            let group = token_group(tokens.len(), "[^/]+");
            tokens.push(caps[0][1..].to_string());
            group
        });

    with_regex(&format!("^{}$", pattern), |re| {
        key_get_captures(re, key1, &tokens, path_var)
    })
    .map_err(|e| e.to_string())
}

// The pattern variables are put into named groups, because key2 can carry
// capture groups of its own, e.g. "/(a|b)/{id}".
fn token_group(i: usize, expr: &str) -> String {
    format!("(?P<{}>{})", token_group_name(i), expr)
}

fn token_group_name(i: usize) -> String {
    format!("casbinToken{}", i)
}

fn key_get_captures(
    re: &Regex,
    key1: &str,
    tokens: &[String],
    path_var: &str,
) -> String {
    re.captures(key1)
        .and_then(|caps| {
            let i = tokens.iter().position(|t| t == path_var)?;
            caps.name(&token_group_name(i))
        })
        .map_or_else(String::new, |m| m.as_str().to_string())
}

/// key_match3 determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *
/// For example, "/foo/bar" matches "/foo/*", "/resource1" matches "/{resource}"
pub fn key_match3(key1: &str, key2: &str) -> bool {
    try_key_match3(key1, key2).unwrap_or(false)
}

fn try_key_match3(key1: &str, key2: &str) -> Result<bool, String> {
    let mut key2: Cow<str> = if key2.contains("/*") {
        key2.replace("/*", "/.*").into()
    } else {
        key2.into()
    };

    key2 = MAT_P.replace_all(&key2, "[^/]+").to_string().into();

    try_regex_match(key1, &format!("^{}$", key2))
}

/// key_get3 returns value matched pattern
/// For example, "project/proj_project1_admin/" matches "project/proj_{project}_admin/"
/// if the pathVar == "project", then "project1" will be returned.
pub fn key_get3(key1: &str, key2: &str, path_var: &str) -> String {
    try_key_get3(key1, key2, path_var).unwrap_or_default()
}

fn try_key_get3(
    key1: &str,
    key2: &str,
    path_var: &str,
) -> Result<String, String> {
    let key2: Cow<str> = if key2.contains("/*") {
        key2.replace("/*", "/.*").into()
    } else {
        key2.into()
    };

    let mut tokens = Vec::new();
    let pattern = MAT_BRACE_PARAM
        .replace_all(&key2, |caps: &regex::Captures| {
            let group = token_group(tokens.len(), "[^/]+?");
            tokens.push(caps[0][1..caps[0].len() - 1].to_string());
            group
        })
        .replace('{', "\\{");

    with_regex(&format!("^{}$", pattern), |re| {
        key_get_captures(re, key1, &tokens, path_var)
    })
    .map_err(|e| e.to_string())
}

/// KeyMatch4 determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *.
/// Besides what KeyMatch3 does, KeyMatch4 can also match repeated patterns:
///   - "/parent/123/child/123" matches "/parent/{id}/child/{id}"
///   - "/parent/123/child/456" does not match "/parent/{id}/child/{id}"
///
/// But KeyMatch3 will match both.
pub fn key_match4(key1: &str, key2: &str) -> bool {
    try_key_match4(key1, key2).unwrap_or(false)
}

fn try_key_match4(key1: &str, key2: &str) -> Result<bool, String> {
    let key2 = key2.replace("/*", "/.*");
    let mut tokens = Vec::new();

    let key2 = MAT_BRACE_PARAM.replace_all(&key2, |caps: &regex::Captures| {
        let group = token_group(tokens.len(), "[^/]+");
        tokens.push(caps[0][1..caps[0].len() - 1].to_string());
        group
    });

    with_regex(&format!("^{}$", key2), |re| {
        key_match4_captures(re, key1, &tokens)
    })
    .map_err(|e| e.to_string())
}

fn key_match4_captures(re: &Regex, key1: &str, tokens: &[String]) -> bool {
    let caps = match re.captures(key1) {
        Some(caps) => caps,
        None => return false,
    };

    let mut values = HashMap::new();
    for (i, token) in tokens.iter().enumerate() {
        let value = caps.name(&token_group_name(i)).map_or("", |m| m.as_str());
        if *values.entry(token).or_insert(value) != value {
            return false;
        }
    }
    true
}

/// KeyMatch5 determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *
/// For example,
///   - "/foo/bar?status=1&type=2" matches "/foo/bar"
///   - "/parent/child1" and "/parent/child1" matches "/parent/*"
///   - "/parent/child1?status=1" matches "/parent/*".
pub fn key_match5(key1: &str, key2: &str) -> bool {
    try_key_match5(key1, key2).unwrap_or(false)
}

fn try_key_match5(key1: &str, key2: &str) -> Result<bool, String> {
    let key1 = if let Some(i) = key1.find('?') {
        &key1[..i]
    } else {
        key1
    };

    let key2 = key2.replace("/*", "/.*");
    let key2 = MAT_BRACE_PARAM.replace_all(&key2, "[^/]+");

    try_regex_match(key1, &format!("^{}$", key2))
}

// regex_match determines whether key1 matches the pattern of key2 in regular expression.
// An invalid pattern matches nothing; in a matcher it is reported as an error.
pub fn regex_match(key1: &str, key2: &str) -> bool {
    try_regex_match(key1, key2).unwrap_or(false)
}

fn try_regex_match(key1: &str, key2: &str) -> Result<bool, String> {
    with_regex(key2, |re| re.is_match(key1)).map_err(|e| e.to_string())
}

// ip_match determines whether IP address ip1 matches the pattern of IP address ip2, ip2 can be an IP address or a CIDR pattern.
// For example, "192.168.2.123" matches "192.168.2.0/24"
// An invalid argument matches nothing; in a matcher it is reported as an error.
#[cfg(feature = "ip")]
pub fn ip_match(key1: &str, key2: &str) -> bool {
    try_ip_match(key1, key2).unwrap_or(false)
}

#[cfg(feature = "ip")]
fn try_ip_match(key1: &str, key2: &str) -> Result<bool, String> {
    let ip_addr1 = key1
        .parse::<IpAddr>()
        .map_err(|_| format!("{:?} is not an IP address", key1))?
        .to_canonical();
    let invalid_ip2 =
        || format!("{:?} is neither an IP address nor a CIDR", key2);

    let (addr2, prefix) = match key2.split_once('/') {
        Some((addr2, prefix)) => (addr2, Some(prefix)),
        None => (key2, None),
    };
    let ip_addr2 = addr2.parse::<IpAddr>().map_err(|_| invalid_ip2())?;

    let Some(prefix) = prefix else {
        return Ok(ip_addr1 == ip_addr2.to_canonical());
    };
    let prefix = prefix.parse::<u8>().map_err(|_| invalid_ip2())?;

    // ::ffff:a.b.c.d/n with n >= 96 is the IPv4 network a.b.c.d/(n - 96)
    let mapped = match ip_addr2 {
        IpAddr::V6(v6) if prefix >= 96 => v6.to_ipv4_mapped(),
        _ => None,
    };
    let ip_network = match mapped {
        Some(v4) => IpNetwork::new_truncate(IpAddr::V4(v4), prefix - 96),
        None => IpNetwork::new_truncate(ip_addr2, prefix),
    }
    .map_err(|_| invalid_ip2())?;

    Ok(ip_network.contains(ip_addr1))
}

// glob_match determines whether key1 matches the pattern of key2 using glob pattern
// An invalid pattern matches nothing; in a matcher it is reported as an error.
#[cfg(feature = "glob")]
pub fn glob_match(key1: &str, key2: &str) -> bool {
    try_glob_match(key1, key2).unwrap_or(false)
}

#[cfg(feature = "glob")]
fn try_glob_match(key1: &str, key2: &str) -> Result<bool, String> {
    Ok(GlobBuilder::new(key2)
        .literal_separator(true)
        .build()
        .map_err(|e| e.to_string())?
        .compile_matcher()
        .is_match(key1))
}

// Registers the built-in matcher functions that take a pattern so that an
// invalid pattern fails the enforcement with an error instead of matching
// nothing.
pub(crate) fn register_fallible_functions(engine: &mut Engine) {
    register_fallible2(engine, "keyMatch2", try_key_match2);
    register_fallible3(engine, "keyGet2", try_key_get2);
    register_fallible2(engine, "keyMatch3", try_key_match3);
    register_fallible3(engine, "keyGet3", try_key_get3);
    register_fallible2(engine, "keyMatch4", try_key_match4);
    register_fallible2(engine, "keyMatch5", try_key_match5);
    register_fallible2(engine, "regexMatch", try_regex_match);
    #[cfg(feature = "glob")]
    register_fallible2(engine, "globMatch", try_glob_match);
    #[cfg(feature = "ip")]
    register_fallible2(engine, "ipMatch", try_ip_match);
}

fn register_fallible2<T: Into<Dynamic> + 'static>(
    engine: &mut Engine,
    name: &'static str,
    f: fn(&str, &str) -> Result<T, String>,
) {
    engine.register_fn(
        name,
        move |a: Dynamic, b: Dynamic| -> Result<Dynamic, Box<EvalAltResult>> {
            f(&dynamic_to_str(&a), &dynamic_to_str(&b))
                .map(Into::into)
                .map_err(|e| format!("{}: {}", name, e).into())
        },
    );
}

fn register_fallible3<T: Into<Dynamic> + 'static>(
    engine: &mut Engine,
    name: &'static str,
    f: fn(&str, &str, &str) -> Result<T, String>,
) {
    engine.register_fn(
        name,
        move |a: Dynamic,
              b: Dynamic,
              c: Dynamic|
              -> Result<Dynamic, Box<EvalAltResult>> {
            f(
                &dynamic_to_str(&a),
                &dynamic_to_str(&b),
                &dynamic_to_str(&c),
            )
            .map(Into::into)
            .map_err(|e| format!("{}: {}", name, e).into())
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_match() {
        assert!(key_match("/foo/bar", "/foo/*"));
        assert!(!key_match("/bar/foo", "/foo/*"));
        assert!(key_match("/bar", "/ba*"));
        assert!(!key_match("ééééé", "/foo/*"));
        assert!(key_match("/éé/bar", "/éé/*"));
    }

    #[test]
    fn test_key_get() {
        assert_eq!(key_get("/foo", "/foo"), "");
        assert_eq!(key_get("/foo", "/foo*"), "");
        assert_eq!(key_get("/foo", "/foo/*"), "");
        assert_eq!(key_get("/foo/bar", "/foo"), "");
        assert_eq!(key_get("/foo/bar", "/foo*"), "/bar");
        assert_eq!(key_get("/foo/bar", "/foo/*"), "bar");
        assert_eq!(key_get("/foobar", "/foo"), "");
        assert_eq!(key_get("/foobar", "/foo*"), "bar");
        assert_eq!(key_get("/foobar", "/foo/*"), "");
        assert_eq!(key_get("ééééé", "/foo/*"), "");
        assert_eq!(key_get("/éé/bar", "/éé/*"), "bar");
    }

    #[test]
    fn test_key_match2() {
        assert!(key_match2("/foo/bar", "/foo/*"));
        assert!(key_match2("/foo/bar/baz", "/foo/*"));
        assert!(key_match2("/foo/baz", "/foo/:bar"));
        assert!(key_match2("/foo/baz", "/:foo/:bar"));
        assert!(key_match2("/foo/baz/foo", "/foo/:bar/foo"));
        assert!(!key_match2("/baz", "/foo"));

        // GH Issue #282
        assert!(key_match2("/foo/bar", "/foo/:"));
        assert!(!key_match2("/foo/bar/baz", "/foo/:"));
        assert!(key_match2("/foo/bar/baz", "/foo/:/baz"));
        assert!(!key_match2("/foo/bar", "/foo/:/baz"));
    }

    #[test]
    fn test_key_get2() {
        assert_eq!(key_get2("/foo", "/foo", "id"), "");
        assert_eq!(key_get2("/foo", "/foo*", "id"), "");
        assert_eq!(key_get2("/foo", "/foo/*", "id"), "");
        assert_eq!(key_get2("/foo/bar", "/foo", "id"), "");
        assert_eq!(key_get2("/foo/bar", "/foo*", "id"), "");
        assert_eq!(key_get2("/foo/bar", "/foo/*", "id"), "");
        assert_eq!(key_get2("/foobar", "/foo", "id"), "");
        assert_eq!(key_get2("/foobar", "/foo*", "id"), "");
        assert_eq!(key_get2("/foobar", "/foo/*", "id"), "");

        assert_eq!(key_get2("/", "/:resource", "resource"), "");
        assert_eq!(
            key_get2("/resource1", "/:resource", "resource"),
            "resource1"
        );
        assert_eq!(key_get2("/myid", "/:id/using/:resId", "id"), "");
        assert_eq!(
            key_get2("/myid/using/myresid", "/:id/using/:resId", "id"),
            "myid"
        );
        assert_eq!(
            key_get2("/myid/using/myresid", "/:id/using/:resId", "resId"),
            "myresid"
        );

        assert_eq!(key_get2("/proxy/myid", "/proxy/:id/*", "id"), "");
        assert_eq!(key_get2("/proxy/myid/", "/proxy/:id/*", "id"), "myid");
        assert_eq!(key_get2("/proxy/myid/res", "/proxy/:id/*", "id"), "myid");
        assert_eq!(
            key_get2("/proxy/myid/res/res2", "/proxy/:id/*", "id"),
            "myid"
        );
        assert_eq!(
            key_get2("/proxy/myid/res/res2/res3", "/proxy/:id/*", "id"),
            "myid"
        );
        assert_eq!(
            key_get2("/proxy/myid/res/res2/res3", "/proxy/:id/res/*", "id"),
            "myid"
        );
        assert_eq!(key_get2("/proxy/", "/proxy/:id/*", "id"), "");

        assert_eq!(key_get2("/alice", "/:id", "id"), "alice");
        assert_eq!(key_get2("/alice/all", "/:id/all", "id"), "alice");
        assert_eq!(key_get2("/alice", "/:id/all", "id"), "");
        assert_eq!(key_get2("/alice/all", "/:id", "id"), "");

        assert_eq!(key_get2("/alice/all", "/:/all", ""), "");
    }

    #[test]
    fn test_regex_match() {
        assert!(regex_match("foobar", "^foo*"));
        assert!(!regex_match("barfoo", "^foo*"));
    }

    #[test]
    fn test_key_match3() {
        assert!(key_match3("/foo/bar", "/foo/*"));
        assert!(key_match3("/foo/bar/baz", "/foo/*"));
        assert!(key_match3("/foo/baz", "/foo/{bar}"));
        assert!(key_match3("/foo/baz/foo", "/foo/{bar}/foo"));
        assert!(!key_match3("/baz", "/foo"));

        // GH Issue #282
        assert!(key_match3("/foo/bar", "/foo/{}"));
        assert!(key_match3("/foo/{}", "/foo/{}"));
        assert!(!key_match3("/foo/bar/baz", "/foo/{}"));
        assert!(!key_match3("/foo/bar", "/foo/{}/baz"));
        assert!(key_match3("/foo/bar/baz", "/foo/{}/baz"));
    }

    #[test]
    fn test_key_get3() {
        assert_eq!(key_get3("/foo", "/foo", "id"), "");
        assert_eq!(key_get3("/foo", "/foo*", "id"), "");
        assert_eq!(key_get3("/foo", "/foo/*", "id"), "");
        assert_eq!(key_get3("/foo/bar", "/foo", "id"), "");
        assert_eq!(key_get3("/foo/bar", "/foo*", "id"), "");
        assert_eq!(key_get3("/foo/bar", "/foo/*", "id"), "");
        assert_eq!(key_get3("/foobar", "/foo", "id"), "");
        assert_eq!(key_get3("/foobar", "/foo*", "id"), "");
        assert_eq!(key_get3("/foobar", "/foo/*", "id"), "");

        assert_eq!(key_get3("/", "/{resource}", "resource"), "");
        assert_eq!(
            key_get3("/resource1", "/{resource}", "resource"),
            "resource1"
        );
        assert_eq!(key_get3("/myid", "/{id}/using/{resId}", "id"), "");
        assert_eq!(
            key_get3("/myid/using/myresid", "/{id}/using/{resId}", "id"),
            "myid"
        );
        assert_eq!(
            key_get3("/myid/using/myresid", "/{id}/using/{resId}", "resId"),
            "myresid"
        );

        assert_eq!(key_get3("/proxy/myid", "/proxy/{id}/*", "id"), "");
        assert_eq!(key_get3("/proxy/myid/", "/proxy/{id}/*", "id"), "myid");
        assert_eq!(key_get3("/proxy/myid/res", "/proxy/{id}/*", "id"), "myid");
        assert_eq!(
            key_get3("/proxy/myid/res/res2", "/proxy/{id}/*", "id"),
            "myid"
        );
        assert_eq!(
            key_get3("/proxy/myid/res/res2/res3", "/proxy/{id}/*", "id"),
            "myid"
        );
        assert_eq!(
            key_get3("/proxy/myid/res/res2/res3", "/proxy/{id}/res/*", "id"),
            "myid"
        );
        assert_eq!(key_get3("/proxy/", "/proxy/{id}/*", "id"), "");

        assert_eq!(
            key_get3(
                "/api/group1_group_name/project1_admin/info",
                "/api/{proj}_admin/info",
                "proj"
            ),
            ""
        );
        assert_eq!(
            key_get3("/{id/using/myresid", "/{id/using/{resId}", "resId"),
            "myresid"
        );
        assert_eq!(
            key_get3(
                "/{id/using/myresid/status}",
                "/{id/using/{resId}/status}",
                "resId"
            ),
            "myresid"
        );

        assert_eq!(
            key_get3("/proxy/myid/res/res2/res3", "/proxy/{id}/*/{res}", "res"),
            "res3"
        );
        assert_eq!(
            key_get3(
                "/api/project1_admin/info",
                "/api/{proj}_admin/info",
                "proj"
            ),
            "project1"
        );
        assert_eq!(
            key_get3(
                "/api/group1_group_name/project1_admin/info",
                "/api/{g}_{gn}/{proj}_admin/info",
                "g"
            ),
            "group1"
        );
        assert_eq!(
            key_get3(
                "/api/group1_group_name/project1_admin/info",
                "/api/{g}_{gn}/{proj}_admin/info",
                "gn"
            ),
            "group_name"
        );
        assert_eq!(
            key_get3(
                "/api/group1_group_name/project1_admin/info",
                "/api/{g}_{gn}/{proj}_admin/info",
                "proj"
            ),
            "project1"
        );
    }

    #[test]
    fn test_key_match4() {
        assert!(key_match4(
            "/parent/123/child/123",
            "/parent/{id}/child/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/456",
            "/parent/{id}/child/{id}"
        ));
        assert!(key_match4(
            "/parent/123/child/123",
            "/parent/{id}/child/{another_id}"
        ));
        assert!(key_match4(
            "/parent/123/child/456",
            "/parent/{id}/child/{another_id}"
        ));
        assert!(key_match4(
            "/parent/123/child/123",
            "/parent/{id}/child/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/456",
            "/parent/{id}/child/{id}"
        ));
        assert!(key_match4(
            "/parent/123/child/123",
            "/parent/{id}/child/{another_id}"
        ));
        assert!(key_match4(
            "/parent/123/child/123/book/123",
            "/parent/{id}/child/{id}/book/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/123/book/456",
            "/parent/{id}/child/{id}/book/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/456/book/123",
            "/parent/{id}/child/{id}/book/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/456/book/",
            "/parent/{id}/child/{id}/book/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/456",
            "/parent/{id}/child/{id}/book/{id}"
        ));
        assert!(!key_match4(
            "/parent/123/child/123",
            "/parent/{i/d}/child/{i/d}"
        ));
    }

    #[test]
    fn test_key_pattern_with_own_groups() {
        assert_eq!(key_get2("/a/123", "/(a|b)/:id", "id"), "123");
        assert_eq!(key_get3("/b/123", "/(a|b)/{id}", "id"), "123");
        assert!(key_match4("/a/123/123", "/(a|b)/{id}/{id}"));
        assert!(!key_match4("/a/123/456", "/(a|b)/{id}/{id}"));
        assert!(!key_match4("/123/a/123", "/{id}/(a|b)/{id}x"));
    }

    #[test]
    fn test_key_match5() {
        assert!(key_match5("/foo/bar?status=1&type=2", "/foo/bar"));
        assert!(key_match5("/parent/child1", "/parent/*"));
        assert!(key_match5("/parent/child1?status=1", "/parent/*"));
        assert!(key_match5("/parent/child1?status=1", "/parent/child1"));
    }

    #[cfg(feature = "ip")]
    #[test]
    fn test_ip_match() {
        assert!(ip_match("::1", "::0:1"));
        assert!(ip_match("192.168.1.1", "192.168.1.1"));
        assert!(ip_match("127.0.0.1", "::ffff:127.0.0.1"));
        assert!(ip_match("::ffff:127.0.0.1", "127.0.0.1"));
        assert!(ip_match("::ffff:127.0.0.1", "::ffff:127.0.0.1"));
        assert!(ip_match("192.168.2.123", "192.168.2.0/24"));
        assert!(!ip_match("::1", "127.0.0.2"));
        assert!(!ip_match("192.168.2.189", "192.168.1.134/26"));
    }

    #[cfg(feature = "ip")]
    #[test]
    fn test_ip_match_ipv4_mapped() {
        assert!(ip_match("::ffff:192.168.2.123", "192.168.2.0/24"));
        assert!(!ip_match("::ffff:192.168.3.1", "192.168.2.0/24"));
        assert!(ip_match("192.168.2.123", "::ffff:192.168.2.0/120"));
        assert!(ip_match("::ffff:192.168.2.123", "::ffff:192.168.2.0/120"));
        assert!(!ip_match("192.168.3.1", "::ffff:192.168.2.0/120"));
        assert!(ip_match("192.168.2.123", "::ffff:0.0.0.0/96"));
        assert!(ip_match("127.0.0.1", "::ffff:127.0.0.1/128"));
        assert!(!ip_match("127.0.0.2", "::ffff:127.0.0.1/128"));
        assert!(!ip_match("192.168.2.123", "::/0"));
        assert!(!ip_match("::ffff:192.168.2.123", "::/0"));
        assert!(!ip_match("::ffff:192.168.2.123", "::ffff:0:0/80"));
        assert!(ip_match("::1", "::/80"));
    }

    #[cfg(feature = "ip")]
    #[test]
    fn test_ip_match_ipv4_compatible() {
        assert!(!ip_match("0.0.0.1", "::1"));
        assert!(!ip_match("0.0.0.0", "::"));
        assert!(!ip_match("127.0.0.1", "::127.0.0.1"));
        assert!(!ip_match("::127.0.0.1", "127.0.0.1"));
        assert!(!ip_match("::127.0.0.1", "127.0.0.0/8"));
        assert!(!ip_match("0.0.0.1", "::1/128"));
    }

    #[cfg(feature = "ip")]
    #[test]
    fn test_ip_match_invalid_argument() {
        assert!(!ip_match("I am alice", "127.0.0.1"));
        assert!(!ip_match("127.0.0.1", "I am alice"));
        assert!(!ip_match("127.0.0.1", "127.0.0.0/99"));
        assert!(try_ip_match("I am alice", "127.0.0.1").is_err());
        assert!(try_ip_match("127.0.0.1", "I am alice").is_err());
        assert!(try_ip_match("127.0.0.1", "127.0.0.0/99").is_err());
        assert!(try_ip_match("127.0.0.1", "::ffff:127.0.0.1/129").is_err());
        assert!(try_ip_match("127.0.0.1", "127.0.0.0/").is_err());
        assert!(try_ip_match("127.0.0.1", "127.0.0.0/8/8").is_err());
    }

    #[test]
    fn test_invalid_pattern() {
        assert!(!regex_match("foo", "foo("));
        assert!(!key_match2("/foo/(", "/foo/("));
        assert!(!key_match3("/foo/(", "/foo/("));
        assert!(!key_match4("/foo/(", "/foo/("));
        assert!(!key_match5("/foo/(", "/foo/("));
        assert_eq!(key_get2("/foo/(", "/foo/(/:id", "id"), "");
        assert_eq!(key_get3("/foo/(", "/foo/(/{id}", "id"), "");
        assert!(try_regex_match("foo", "foo(").is_err());
        assert!(try_key_match2("/foo/(", "/foo/(").is_err());
        assert!(try_key_get3("/foo/(", "/foo/(/{id}", "id").is_err());
    }

    #[cfg(feature = "glob")]
    #[test]
    fn test_glob_match() {
        assert!(glob_match("/abc/123", "/abc/*"));
        assert!(!glob_match("/abc/123/456", "/abc/*"));
        assert!(glob_match("/abc/123/456", "/abc/**"));
        assert!(!glob_match("/abc/[", "/abc/["));
        assert!(try_glob_match("/abc/[", "/abc/[").is_err());
    }
}
