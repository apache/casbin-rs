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

use crate::{error::ModelError, rbac::RoleManager, Result};

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Checks the links in a role manager for logical errors, such as cycles in
/// role inheritance.
pub trait Detector: Send + Sync {
    fn check(&self, rm: &dyn RoleManager) -> Result<()>;
}

/// Reports the first cycle in role inheritance as
/// `cycle detected: a -> b -> a`. Role managers that cannot list their links
/// are not checked.
#[derive(Default)]
pub struct DefaultDetector;

impl Detector for DefaultDetector {
    fn check(&self, rm: &dyn RoleManager) -> Result<()> {
        let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let listed = rm.range_links(&mut |name1, name2, _| {
            graph
                .entry(name1.to_owned())
                .or_default()
                .insert(name2.to_owned());
            graph.entry(name2.to_owned()).or_default();
        });
        if !listed {
            return Ok(());
        }

        let mut done = HashMap::new();
        for root in graph.keys() {
            if done.contains_key(root) {
                continue;
            }
            let mut path = vec![root];
            let mut stack = vec![graph[root].iter()];
            done.insert(root, false);
            while let Some(roles) = stack.last_mut() {
                let Some(role) = roles.next() else {
                    stack.pop();
                    if let Some(node) = path.pop() {
                        done.insert(node, true);
                    }
                    continue;
                };
                match done.get(role) {
                    Some(true) => {}
                    Some(false) => {
                        let start =
                            path.iter().position(|x| *x == role).unwrap_or(0);
                        let mut cycle: Vec<&str> =
                            path[start..].iter().map(|x| x.as_str()).collect();
                        cycle.push(role);
                        return Err(ModelError::Other(format!(
                            "cycle detected: {}",
                            cycle.join(" -> ")
                        ))
                        .into());
                    }
                    None => {
                        done.insert(role, false);
                        path.push(role);
                        stack.push(graph[role].iter());
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DefaultRoleManager;

    fn check(links: &[(&str, &str)]) -> Result<()> {
        let mut rm = DefaultRoleManager::new(10);
        for (name1, name2) in links {
            rm.add_link(name1, name2, None);
        }
        DefaultDetector.check(&rm)
    }

    #[test]
    fn test_default_detector() {
        assert!(check(&[]).is_ok());
        assert!(check(&[("a", "b"), ("b", "c"), ("a", "c")]).is_ok());
        assert_eq!(
            check(&[("a", "b"), ("b", "a")]).unwrap_err().to_string(),
            "Casbin Model Error: `Other(\"cycle detected: a -> b -> a\")`"
        );
        assert!(check(&[("u", "a"), ("a", "b"), ("b", "c"), ("c", "a")])
            .unwrap_err()
            .to_string()
            .contains("cycle detected: a -> b -> c -> a"));

        let names: Vec<String> =
            (0..10000).map(|i| format!("u{}", i)).collect();
        let mut links: Vec<(&str, &str)> =
            names.windows(2).map(|x| (&*x[0], &*x[1])).collect();
        assert!(check(&links).is_ok());
        links.push(("u9999", "u0"));
        assert!(check(&links).is_err());
    }

    #[test]
    fn test_default_detector_skips_unlisted_links() {
        struct Opaque;
        impl RoleManager for Opaque {
            fn clear(&mut self) {}
            fn add_link(&mut self, _: &str, _: &str, _: Option<&str>) {}
            fn matching_fn(
                &mut self,
                _: Option<crate::MatchingFn>,
                _: Option<crate::MatchingFn>,
            ) {
            }
            fn delete_link(
                &mut self,
                _: &str,
                _: &str,
                _: Option<&str>,
            ) -> Result<()> {
                Ok(())
            }
            fn has_link(&self, _: &str, _: &str, _: Option<&str>) -> bool {
                true
            }
            fn get_roles(&self, _: &str, _: Option<&str>) -> Vec<String> {
                vec![]
            }
            fn get_users(&self, _: &str, _: Option<&str>) -> Vec<String> {
                vec![]
            }
        }
        assert!(DefaultDetector.check(&Opaque).is_ok());
    }
}
