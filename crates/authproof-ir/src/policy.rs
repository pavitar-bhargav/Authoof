//! Typed schema and validation for `authoof.yaml` project policies.

use std::collections::HashSet;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::model::{AuthGuard, HttpMethod};

/// The policy schema version supported by this crate.
pub const SUPPORTED_POLICY_VERSION: u32 = 1;

/// Project policy parsed from `authoof.yaml`.
///
/// Unknown fields are rejected at every level so configuration typos fail loudly
/// instead of silently weakening verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    /// Schema version; must equal [`SUPPORTED_POLICY_VERSION`].
    pub version: u32,
    /// Every role known to the application.
    pub roles: Vec<String>,
    /// Optional role treated as the tenant administrator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_role: Option<String>,
    /// Optional role inheritance declarations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_hierarchy: Vec<RoleHierarchy>,
    /// Tables that carry a tenant column and must be tenant-scoped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenant_tables: Vec<TenantTableRule>,
    /// Route-level authorization expectations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_rules: Vec<RouteRule>,
    /// Additional project-specific invariants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_invariants: Vec<InvariantRule>,
    /// Explicit mappings from application dependency names to modeled guards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_guards: Vec<CustomGuardRule>,
    /// Session GUC names trusted to hold the authenticated user's tenant id
    /// when set outside the handler (for example by connection middleware).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_session_gucs: Vec<String>,
}

/// A dependency function name mapped to the guard it enforces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomGuardRule {
    /// Dependency function name as written in the application.
    pub name: String,
    /// Guard semantics enforced by that dependency.
    pub guard: AuthGuard,
}

/// A role inheriting all permissions of the listed roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleHierarchy {
    pub role: String,
    pub inherits: Vec<String>,
}

/// A rule declaring that a database table must be isolated per tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantTableRule {
    pub table: String,
    pub tenant_column: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_column: Option<String>,
    #[serde(default)]
    pub require_rls: bool,
}

/// A rule describing who may call a route path or glob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
    pub path: String,
    pub methods: Vec<HttpMethod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_roles: Vec<String>,
    #[serde(default)]
    pub allow_public: bool,
}

/// A project-specific invariant that must hold across endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantRule {
    pub id: String,
    pub description: String,
    pub expression: String,
}

/// Why a parsed policy failed semantic validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyValidationError {
    #[error("unsupported policy version {found}; expected {supported}")]
    UnsupportedVersion { found: u32, supported: u32 },
    #[error("policy must declare at least one role")]
    EmptyRoles,
    #[error("role names must not be empty")]
    EmptyRoleName,
    #[error("role `{role}` is declared more than once")]
    DuplicateRole { role: String },
    #[error("admin_role `{role}` is not declared in roles")]
    UnknownAdminRole { role: String },
    #[error("role hierarchy for `{role}` is declared more than once")]
    DuplicateRoleHierarchy { role: String },
    #[error("role hierarchy for `{role}` references undeclared role `{inherited}`")]
    UnknownInheritedRole { role: String, inherited: String },
    #[error("role hierarchy references undeclared role `{role}`")]
    UnknownHierarchyRole { role: String },
    #[error("role `{role}` cannot inherit from itself")]
    SelfInheritance { role: String },
    #[error("tenant table rules must name a table")]
    EmptyTableName,
    #[error("tenant table `{table}` is declared more than once")]
    DuplicateTableRule { table: String },
    #[error("tenant table `{table}` must declare a tenant column")]
    EmptyTenantColumn { table: String },
    #[error("tenant table `{table}` declares an empty owner column")]
    EmptyOwnerColumn { table: String },
    #[error("route rule at index {index} must have a non-empty path")]
    EmptyRoutePath { index: usize },
    #[error("route rule path `{path}` must start with `/`")]
    RoutePathNotAbsolute { path: String },
    #[error("route rule for `{path}` must declare at least one method")]
    EmptyRouteMethods { path: String },
    #[error("route rule for `{path}` must declare required_roles or allow_public: true")]
    RouteRuleMissingAuthorization { path: String },
    #[error("route rule for `{path}` cannot both allow_public and require roles")]
    RouteRuleConflictingPublic { path: String },
    #[error("route rule for `{path}` requires undeclared role `{role}`")]
    UnknownRouteRole { path: String, role: String },
    #[error("invariant id must not be empty")]
    EmptyInvariantId,
    #[error("invariant id `{id}` is declared more than once")]
    DuplicateInvariant { id: String },
    #[error("invariant `{id}` must have a non-empty description and expression")]
    IncompleteInvariant { id: String },
    #[error("custom guard name must not be empty")]
    EmptyCustomGuardName,
    #[error("custom guard `{name}` is declared more than once")]
    DuplicateCustomGuard { name: String },
    #[error("custom guard `{name}` references undeclared role `{role}`")]
    UnknownCustomGuardRole { name: String, role: String },
}

/// Failure to parse or validate a policy document.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to parse policy YAML: {0}")]
    Parse(#[from] serde_yaml::Error),
    #[error(transparent)]
    Validation(#[from] PolicyValidationError),
}

impl PolicySpec {
    /// Parse a YAML policy document and validate its semantics.
    #[expect(
        clippy::should_implement_trait,
        reason = "the inherent constructor is the documented entry point; FromStr shares the same parser"
    )]
    pub fn from_str(source: &str) -> Result<Self, PolicyError> {
        parse_policy(source)
    }

    /// Check versions, role references, duplicates, and required declarations.
    pub fn validate(&self) -> Result<(), PolicyValidationError> {
        if self.version != SUPPORTED_POLICY_VERSION {
            return Err(PolicyValidationError::UnsupportedVersion {
                found: self.version,
                supported: SUPPORTED_POLICY_VERSION,
            });
        }
        self.validate_roles()?;
        self.validate_tenant_tables()?;
        self.validate_route_rules()?;
        self.validate_custom_guards()?;
        self.validate_custom_invariants()
    }

    fn validate_roles(&self) -> Result<(), PolicyValidationError> {
        if self.roles.is_empty() {
            return Err(PolicyValidationError::EmptyRoles);
        }
        let mut seen = HashSet::new();
        for role in &self.roles {
            if role.trim().is_empty() {
                return Err(PolicyValidationError::EmptyRoleName);
            }
            if !seen.insert(role.as_str()) {
                return Err(PolicyValidationError::DuplicateRole { role: role.clone() });
            }
        }
        if let Some(admin_role) = &self.admin_role {
            if !seen.contains(admin_role.as_str()) {
                return Err(PolicyValidationError::UnknownAdminRole {
                    role: admin_role.clone(),
                });
            }
        }
        let mut hierarchy_seen = HashSet::new();
        for entry in &self.role_hierarchy {
            if !hierarchy_seen.insert(entry.role.as_str()) {
                return Err(PolicyValidationError::DuplicateRoleHierarchy {
                    role: entry.role.clone(),
                });
            }
            if !seen.contains(entry.role.as_str()) {
                return Err(PolicyValidationError::UnknownHierarchyRole {
                    role: entry.role.clone(),
                });
            }
            for inherited in &entry.inherits {
                if inherited == &entry.role {
                    return Err(PolicyValidationError::SelfInheritance {
                        role: entry.role.clone(),
                    });
                }
                if !seen.contains(inherited.as_str()) {
                    return Err(PolicyValidationError::UnknownInheritedRole {
                        role: entry.role.clone(),
                        inherited: inherited.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_tenant_tables(&self) -> Result<(), PolicyValidationError> {
        let mut seen = HashSet::new();
        for rule in &self.tenant_tables {
            if rule.table.trim().is_empty() {
                return Err(PolicyValidationError::EmptyTableName);
            }
            if !seen.insert(rule.table.as_str()) {
                return Err(PolicyValidationError::DuplicateTableRule {
                    table: rule.table.clone(),
                });
            }
            if rule.tenant_column.trim().is_empty() {
                return Err(PolicyValidationError::EmptyTenantColumn {
                    table: rule.table.clone(),
                });
            }
            if rule
                .owner_column
                .as_deref()
                .is_some_and(|column| column.trim().is_empty())
            {
                return Err(PolicyValidationError::EmptyOwnerColumn {
                    table: rule.table.clone(),
                });
            }
        }
        Ok(())
    }

    fn validate_route_rules(&self) -> Result<(), PolicyValidationError> {
        let roles: HashSet<&str> = self.roles.iter().map(String::as_str).collect();
        for (index, rule) in self.route_rules.iter().enumerate() {
            if rule.path.trim().is_empty() {
                return Err(PolicyValidationError::EmptyRoutePath { index });
            }
            if !rule.path.starts_with('/') {
                return Err(PolicyValidationError::RoutePathNotAbsolute {
                    path: rule.path.clone(),
                });
            }
            if rule.methods.is_empty() {
                return Err(PolicyValidationError::EmptyRouteMethods {
                    path: rule.path.clone(),
                });
            }
            if rule.allow_public && !rule.required_roles.is_empty() {
                return Err(PolicyValidationError::RouteRuleConflictingPublic {
                    path: rule.path.clone(),
                });
            }
            if !rule.allow_public && rule.required_roles.is_empty() {
                return Err(PolicyValidationError::RouteRuleMissingAuthorization {
                    path: rule.path.clone(),
                });
            }
            for role in &rule.required_roles {
                if !roles.contains(role.as_str()) {
                    return Err(PolicyValidationError::UnknownRouteRole {
                        path: rule.path.clone(),
                        role: role.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_custom_guards(&self) -> Result<(), PolicyValidationError> {
        let roles: HashSet<&str> = self.roles.iter().map(String::as_str).collect();
        let mut seen = HashSet::new();
        for rule in &self.custom_guards {
            if rule.name.trim().is_empty() {
                return Err(PolicyValidationError::EmptyCustomGuardName);
            }
            if !seen.insert(rule.name.as_str()) {
                return Err(PolicyValidationError::DuplicateCustomGuard {
                    name: rule.name.clone(),
                });
            }
            let required_roles: &[String] = match &rule.guard {
                AuthGuard::RequiresRole(roles) | AuthGuard::RequiresAnyRole(roles) => roles,
                _ => &[],
            };
            for role in required_roles {
                if !roles.contains(role.as_str()) {
                    return Err(PolicyValidationError::UnknownCustomGuardRole {
                        name: rule.name.clone(),
                        role: role.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_custom_invariants(&self) -> Result<(), PolicyValidationError> {
        let mut seen = HashSet::new();
        for invariant in &self.custom_invariants {
            if invariant.id.trim().is_empty() {
                return Err(PolicyValidationError::EmptyInvariantId);
            }
            if !seen.insert(invariant.id.as_str()) {
                return Err(PolicyValidationError::DuplicateInvariant {
                    id: invariant.id.clone(),
                });
            }
            if invariant.description.trim().is_empty() || invariant.expression.trim().is_empty() {
                return Err(PolicyValidationError::IncompleteInvariant {
                    id: invariant.id.clone(),
                });
            }
        }
        Ok(())
    }
}

impl FromStr for PolicySpec {
    type Err = PolicyError;

    fn from_str(source: &str) -> Result<Self, Self::Err> {
        parse_policy(source)
    }
}

fn parse_policy(source: &str) -> Result<PolicySpec, PolicyError> {
    let spec: PolicySpec = serde_yaml::from_str(source)?;
    spec.validate()?;
    Ok(spec)
}
