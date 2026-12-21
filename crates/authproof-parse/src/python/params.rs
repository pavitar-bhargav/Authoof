//! Parameter-list extraction shared by handler analysis and helper resolution.

use tree_sitter::Node;

use super::ast;

/// One parameter of a Python function definition.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Parameter<'a> {
    pub name_node: Node<'a>,
    pub type_node: Option<Node<'a>>,
    pub default: Option<Node<'a>>,
    pub node: Node<'a>,
}

impl Parameter<'_> {
    /// Parameter name as written in the source.
    pub(crate) fn name<'a>(&self, source: &'a str) -> &'a str {
        ast::text(self.name_node, source)
    }
}

/// Extract concrete parameters from a `function_definition` node, skipping
/// `*args`/`**kwargs` and bare separators.
pub(crate) fn function_parameters(function: Node<'_>) -> Vec<Parameter<'_>> {
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut cursor = parameters.walk();
    for child in parameters.named_children(&mut cursor) {
        let Some((name_node, type_node, default)) = concrete_parameter(child) else {
            continue;
        };
        result.push(Parameter {
            name_node,
            type_node,
            default,
            node: child,
        });
    }
    result
}

fn concrete_parameter(node: Node<'_>) -> Option<(Node<'_>, Option<Node<'_>>, Option<Node<'_>>)> {
    match node.kind() {
        "identifier" => Some((node, None, None)),
        "default_parameter" => {
            let name = node.child_by_field_name("name")?;
            if name.kind() != "identifier" {
                return None;
            }
            Some((name, None, node.child_by_field_name("value")))
        }
        "typed_default_parameter" => {
            let name = node.child_by_field_name("name")?;
            Some((
                name,
                node.child_by_field_name("type"),
                node.child_by_field_name("value"),
            ))
        }
        "typed_parameter" => {
            let name = ast::first_named_child(node)?;
            if name.kind() != "identifier" {
                return None;
            }
            Some((name, node.child_by_field_name("type"), None))
        }
        _ => None,
    }
}
