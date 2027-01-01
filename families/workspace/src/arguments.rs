//! What the family's capabilities are called with. Every one decodes into one [`Request`],
//! whose members are the union of theirs: its Rust name and its fields are part of a refusal
//! a client reads ("invalid type: string \"local/int-9313\", expected struct Request",
//! "unknown field `colour`, expected one of `machine`, ...", tests/failures.json), so each
//! capability's input is a transparent wrapper of it. The wrapper takes its schema, the one
//! admission checks, from a shape that names only the members that capability takes, so a
//! tool lists only what it takes. A shape is never built outside its tests: only its
//! schema is read. The tests tie each shape to `Request`, so the two cannot drift.

use sw_compute::GuestPath;
use sw_kernel_types::MachineNames;

use crate::fs::{Scope, spelled};
use serde::Deserialize;
use serde_json::Value;
use sw_verb::schemars::JsonSchema;

/// The members every workspace capability takes; the kernel's schema check is the
/// top level, so this decode is the rest.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) machine: String,
    #[serde(default)]
    pub(crate) instance: Option<String>,
    /// Empty only when a revert names the `root` a patch ran in instead.
    #[serde(default)]
    pub(crate) repository: String,
    #[serde(default)]
    pub(crate) repositories: Vec<String>,
    /// A revert's directory under the home, for a `workspace.patch.v1` step that named a root
    /// rather than a repository.
    #[serde(default)]
    pub(crate) root: Option<String>,
    #[serde(default)]
    pub(crate) command: Vec<String>,
    #[serde(default)]
    pub(crate) step: Option<String>,
    #[serde(default)]
    pub(crate) operation: Option<String>,
    #[serde(default)]
    pub(crate) from: Vec<String>,
}

impl Request {
    /// The request `arguments` hold, checked as `edit` and `combine` check it.
    pub(crate) fn of(arguments: &Value) -> Result<Request, String> {
        let request: Request =
            serde_json::from_value(arguments.clone()).map_err(|e| e.to_string())?;
        request.checked()
    }

    /// The request `arguments` hold for `workspace.revert.v1`, allowing neither `repository`
    /// nor `root` to mean the guest home directory (matching `workspace.patch.v1`).
    pub(crate) fn of_revert(arguments: &Value) -> Result<Request, String> {
        if !arguments.is_object() {
            return Err("workspace.revert.v1 arguments must be a JSON object".into());
        }
        let request: Request =
            serde_json::from_value(arguments.clone()).map_err(|e| e.to_string())?;
        request.checked_revert()
    }

    /// The request with a machine named and every repository a path under the guest's home,
    /// or a root under it in place of the repository.
    pub(crate) fn checked(self) -> Result<Request, String> {
        self.checked_with_home_default(false)
    }

    /// Checks a revert request: like [`Request::checked`], except omitting both `repository`
    /// and `root` defaults to the guest home directory (`~`), aligning with `workspace.patch.v1`.
    pub(crate) fn checked_revert(self) -> Result<Request, String> {
        self.checked_with_home_default(true)
    }

    fn checked_with_home_default(self, allow_home_default: bool) -> Result<Request, String> {
        if self.machine.trim().is_empty() {
            return Err("the arguments need a machine".into());
        }
        match (self.repository.is_empty(), &self.root) {
            (true, None) if allow_home_default => {
                self.scope().dir().map_err(|e| e.to_string())?;
            }
            (true, None) => return Err("missing field `repository`".into()),
            (false, Some(_)) => return Err("name the repository or the root, not both".into()),
            (true, Some(_)) => {
                self.scope().dir().map_err(|e| e.to_string())?;
            }
            (false, None) => {
                for repository in self.set() {
                    GuestPath::new(repository.clone()).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(self)
    }

    /// The scope the file verbs name: the repository, or the root under the home.
    pub(crate) fn scope(&self) -> Scope {
        Scope {
            machine: self.machine.clone(),
            instance: self.instance.clone(),
            repository: (!self.repository.is_empty()).then(|| self.repository.clone()),
            repositories: self.repositories.clone(),
            root: self.root.clone(),
        }
    }

    /// What a step's snapshot names the scope by: the repository, or `~/<root>`.
    pub(crate) fn label(&self) -> String {
        self.scope().label()
    }

    /// The workspace's repository set: the repositories named, with the one it runs in,
    /// sorted.
    pub(crate) fn set(&self) -> Vec<String> {
        let mut set: Vec<String> = self.repositories.iter().map(|r| spelled(r)).collect();
        set.push(spelled(&self.repository));
        set.sort();
        set.dedup();
        set
    }

    /// The workspace identity on the same resolved machine as the effect, for Lease and
    /// policy derivation.
    pub(crate) fn workspace_on(
        &self,
        names: &dyn MachineNames,
        instances: &crate::Instances,
    ) -> Option<String> {
        if self.root.is_some() || self.repository.is_empty() {
            return self.scope().workspace_on(names, instances);
        }
        let machine =
            crate::resolve::machine(instances, &self.machine, self.instance.as_deref(), names)?;
        Some(format!("ws:{machine}#{}", self.set().join(",")))
    }
}

/// `workspace.edit.v1`'s arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct EditArguments(#[schemars(with = "EditShape")] pub(crate) Request);

/// `workspace.revert.v1`'s arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct RevertArguments(#[schemars(with = "RevertShape")] pub(crate) Request);

/// `workspace.combine.v1`'s arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct CombineArguments(#[schemars(with = "CombineShape")] pub(crate) Request);

/// The members an edit takes: the machine, its instance, the repository and the
/// workspace's other repositories, the command and the step's name. `required` follows the
/// fields' order.
#[derive(JsonSchema)]
#[cfg_attr(test, derive(serde::Serialize))]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(test), expect(dead_code, reason = "only its schema is read"))]
struct EditShape {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
    repository: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    repositories: Vec<String>,
    command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    step: Option<String>,
}

/// The members a revert takes: the workspace's, or the root a patch ran in, and the edit or
/// patch Operation it reverts.
#[derive(JsonSchema)]
#[cfg_attr(test, derive(serde::Serialize))]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(test), expect(dead_code, reason = "only its schema is read"))]
struct RevertShape {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    repository: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    repositories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    root: Option<String>,
    operation: String,
}

/// The members a combine takes: the workspace's, and the other workspace's repositories.
#[derive(JsonSchema)]
#[cfg_attr(test, derive(serde::Serialize))]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(test), expect(dead_code, reason = "only its schema is read"))]
struct CombineShape {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
    repository: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    repositories: Vec<String>,
    from: Vec<String>,
}

#[cfg(test)]
mod tests {
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use super::*;

    fn some(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    fn texts(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|t| (*t).to_owned()).collect()
    }

    /// `shape`, with every member set, decodes through the verb's wrapper `W` into a
    /// `Request`, and every member the shape's schema names is one the shape serialised.
    /// Each test then checks the reverse: every member of the Request the verb reads came
    /// from the shape, and the members of the other verbs stayed unset.
    fn decodes<S: Serialize + JsonSchema, W: DeserializeOwned>(
        shape: &S,
        request: impl Fn(W) -> Request,
    ) -> Request {
        let value = serde_json::to_value(shape).expect("a shape serialises");
        let members: Vec<&String> = value.as_object().expect("an object").keys().collect();
        let schema = sw_verb::schema::value_of::<S>();
        let named: Vec<&String> = schema["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .collect();
        assert_eq!(members, named, "every member the schema names is set");
        let wrapped: W = serde_json::from_value(value).expect("the shape decodes as Request");
        request(wrapped)
    }

    #[test]
    fn an_edit_shape_decodes_as_its_request() {
        let shape = EditShape {
            machine: "apple/int-9313".into(),
            instance: some("apple"),
            repository: "app".into(),
            repositories: texts(&["web"]),
            command: texts(&["true", "x"]),
            step: some("named"),
        };
        let r = decodes(&shape, |a: EditArguments| a.0);
        assert_eq!(r.machine, shape.machine);
        assert_eq!(r.instance, shape.instance);
        assert_eq!(r.repository, shape.repository);
        assert_eq!(r.repositories, shape.repositories);
        assert_eq!(r.command, shape.command);
        assert_eq!(r.step, shape.step);
        assert_eq!((r.operation, r.from.len(), r.root), (None, 0, None));
    }

    #[test]
    fn a_revert_shape_decodes_as_its_request() {
        let shape = RevertShape {
            machine: "apple/int-9313".into(),
            instance: some("apple"),
            repository: some("app"),
            repositories: texts(&["web"]),
            root: some("work"),
            operation: "op_01M6GZ0NM81S1D9JQ8GS4GHR68".into(),
        };
        let r = decodes(&shape, |a: RevertArguments| a.0);
        assert_eq!(r.machine, shape.machine);
        assert_eq!(r.instance, shape.instance);
        assert_eq!(Some(r.repository.clone()), shape.repository);
        assert_eq!(r.repositories, shape.repositories);
        assert_eq!(r.root, shape.root);
        assert_eq!(r.operation.as_deref(), Some(shape.operation.as_str()));
        assert_eq!((r.command.len(), r.step, r.from.len()), (0, None, 0));
    }

    #[test]
    fn a_combine_shape_decodes_as_its_request() {
        let shape = CombineShape {
            machine: "apple/int-9313".into(),
            instance: some("apple"),
            repository: "app".into(),
            repositories: texts(&["web"]),
            from: texts(&["api", "web"]),
        };
        let r = decodes(&shape, |a: CombineArguments| a.0);
        assert_eq!(r.machine, shape.machine);
        assert_eq!(r.instance, shape.instance);
        assert_eq!(r.repository, shape.repository);
        assert_eq!(r.repositories, shape.repositories);
        assert_eq!(r.from, shape.from);
        assert_eq!((r.command.len(), r.step, r.operation), (0, None, None));
        assert_eq!(r.root, None);
    }

    #[test]
    fn a_revert_names_the_repository_or_the_root_and_the_lease_follows() {
        use sw_kernel_types::AsWritten;
        let empty = crate::resolve::instances(&[], None);
        let rooted = Request::of(&serde_json::json!({"machine": "int-1", "instance": "local",
            "root": "~/work/x", "operation": "op"}))
        .expect("a root alone reads");
        assert_eq!(rooted.label(), "~/work/x");
        assert_eq!(
            rooted.workspace_on(&AsWritten, &empty).expect("workspace"),
            "ws:local/int-1#~/work/x"
        );
        let home = Request::of(&serde_json::json!({"machine": "int-1", "root": "~"}))
            .expect("the home reads");
        assert_eq!(
            home.workspace_on(&AsWritten, &empty).expect("workspace"),
            "ws:int-1#~"
        );
        let both = Request::of(&serde_json::json!({"machine": "int-1", "repository": "app",
            "root": "work"}));
        assert!(both.is_err_and(|e| e.contains("not both")));
        let neither = Request::of(&serde_json::json!({"machine": "int-1"}));
        assert_eq!(neither.err().as_deref(), Some("missing field `repository`"));
        let revert_home = Request::of_revert(&serde_json::json!({
            "machine": "fake/int-9313",
            "operation": "op_01TEST"
        }))
        .expect("revert without repository or root defaults to home scope");
        assert_eq!(revert_home.label(), "~");
        assert_eq!(
            revert_home
                .workspace_on(&AsWritten, &empty)
                .expect("workspace"),
            "ws:fake/int-9313#~"
        );
        assert_eq!(
            revert_home.scope().dir().expect("dir"),
            sw_compute::RunDir::Home
        );
        let outside = Request::of(&serde_json::json!({"machine": "int-1", "root": "/etc"}));
        assert!(outside.is_err(), "an absolute root is refused");
        let repo = Request::of(&serde_json::json!({"machine": "int-1", "repository": "app"}))
            .expect("a repository reads");
        assert_eq!(
            repo.workspace_on(&AsWritten, &empty).expect("workspace"),
            "ws:int-1#app"
        );
    }
}
