use cel_interpreter::{Context, Program, Value};
use regex::RegexBuilder;
use rust_decimal::Decimal;
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::str::FromStr;

/// Result enum for policy evaluation
#[derive(Debug, PartialEq)]
pub enum PolicyEngineError {
    CompilationError(String),
    EvaluationError(String),
    TypeMismatch(String),
}

// --- AUDIT-M03-005 evaluation budgets ---------------------------------------
//
// Rule expressions originate from signed `[immutable]` standard zones but are
// still attacker-influencable content (compromised/malicious issuer, socially
// engineered `.standard` files), and they are evaluated against
// attacker-controlled voucher state. cel-parser/cel-interpreter recursion has
// no built-in depth guard and overflows the thread stack at very small
// nesting depths (measured: paren nesting depth 12 evaluates fine, depth 16
// aborts the whole process with an uncatchable stack-overflow SIGABRT).
// Therefore a cheap STATIC pre-scan runs BEFORE any parsing, and the own AST
// walk enforces recursion/iteration budgets as defense-in-depth.

/// Maximum characters accepted for a single rule expression. Real-world
/// standards use expressions well below this bound; it only rejects
/// pathological inputs.
const MAX_RULE_EXPRESSION_CHARS: usize = 4096;

/// Maximum structural nesting depth of a rule expression. Must stay far below
/// the measured parser stack-overflow cliff (>12) while comfortably above any
/// realistic business rule (~4); also keeps wasm32's small stacks safe.
const MAX_RULE_NESTING_DEPTH: usize = 8;

/// Maximum recursion depth of the project-owned strict AST pre-check.
const MAX_AST_RECURSION_DEPTH: usize = 512;

/// Maximum total comprehension iterations per rule evaluation.
/// Real-world standards comprehend over tiny lists (signature roles);
/// 1_000 is far above any legitimate use while capping quadratic blowup.
const MAX_COMPREHENSION_ITERATIONS: usize = 1_000;

/// Maximum characters accepted for a regex pattern in CEL `matches` (ReDoS prevention).
const MAX_REGEX_PATTERN_CHARS: usize = 128;

/// Maximum compiled size in bytes for a regex in CEL `matches` (memory exhaustion prevention).
const MAX_REGEX_COMPILED_SIZE_BYTES: usize = 2048;

/// Lightweight, zero-heap lexical environment for AST pre-checks.
/// Eliminates HashMap allocations and cloning of voucher/transaction trees.
enum AstEnv<'a> {
    Root {
        voucher: &'a JsonValue,
        transaction: Option<&'a JsonValue>,
    },
    Scope {
        parent: &'a AstEnv<'a>,
        var_name: &'a str,
        var_value: &'a JsonValue,
    },
}

impl<'a> AstEnv<'a> {
    fn get(&self, name: &str) -> Option<&'a JsonValue> {
        match self {
            AstEnv::Root {
                voucher,
                transaction,
            } => match name {
                "Voucher" => Some(voucher),
                "Transaction" => *transaction,
                _ => None,
            },
            AstEnv::Scope {
                parent,
                var_name,
                var_value,
            } => {
                if *var_name == name {
                    Some(var_value)
                } else {
                    parent.get(name)
                }
            }
        }
    }
}

/// The policy engine evaluates CEL rules against a given state
pub struct DynamicPolicyEngine;

impl DynamicPolicyEngine {
    /// Evaluates a single CEL expression against the provided voucher and transaction JSON states.
    pub fn evaluate_rule(
        expression: &str,
        voucher_state: &JsonValue,
        transaction_state: Option<&JsonValue>,
    ) -> Result<bool, PolicyEngineError> {
        // AUDIT-M03-005: static budget check BEFORE any parsing — the
        // third-party parser aborts the process on deeply nested input, so it
        // must never see unbounded expressions.
        Self::check_expression_budget(expression)?;

        let program = Program::compile(expression)
            .map_err(|e| PolicyEngineError::CompilationError(format!("{:?}", e)))?;

        // Parse AST with cel_parser to perform strict path-existence and fail-closed pre-checks
        let ast = cel_parser::Parser::new()
            .parse(expression)
            .map_err(|e| PolicyEngineError::CompilationError(format!("{:?}", e)))?;

        let env = AstEnv::Root {
            voucher: voucher_state,
            transaction: transaction_state,
        };

        // Run AST strict pre-check (validates missing keys, OOB indices,
        // short-circuit paths) under a hard comprehension-iteration budget.
        let mut iteration_budget = MAX_COMPREHENSION_ITERATIONS;
        Self::eval_and_check_ast(&ast, &env, 0, &mut iteration_budget)?;

        let mut context = Context::default();

        let v_val = Self::json_to_cel(voucher_state)?;
        let _ = context.add_variable("Voucher", v_val);

        if let Some(t_state) = transaction_state {
            let t_val = Self::json_to_cel(t_state)?;
            let _ = context.add_variable("Transaction", t_val);
        }

        // Register custom functions
        Self::register_custom_functions(&mut context);

        let result = program
            .execute(&context)
            .map_err(|e| PolicyEngineError::EvaluationError(format!("{:?}", e)))?;

        match result {
            Value::Bool(b) => Ok(b),
            _ => Err(PolicyEngineError::TypeMismatch(
                "Expression did not evaluate to a boolean".into(),
            )),
        }
    }

    /// AUDIT-M03-005: cheap static budget scan over the raw expression string,
    /// executed in a single pass BEFORE `Program::compile`. Bounds expression
    /// length and structural bracket nesting so that neither the third-party
    /// parser nor the interpreter can recurse into an uncatchable stack overflow.
    /// String literals are skipped (quote-aware, with escape handling) to
    /// avoid false rejections; worst-case over-counting still only fails closed.
    fn check_expression_budget(expression: &str) -> Result<(), PolicyEngineError> {
        let mut char_count = 0;
        let mut depth: usize = 0;
        let mut open_quote: Option<char> = None;
        let mut escaped = false;

        for ch in expression.chars() {
            char_count += 1;
            if char_count > MAX_RULE_EXPRESSION_CHARS {
                return Err(PolicyEngineError::CompilationError(format!(
                    "Rule expression exceeds maximum length of {MAX_RULE_EXPRESSION_CHARS} characters"
                )));
            }

            if let Some(q) = open_quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    open_quote = None;
                }
                continue;
            }

            match ch {
                '\'' | '"' => open_quote = Some(ch),
                '(' | '[' | '{' => {
                    depth += 1;
                    if depth > MAX_RULE_NESTING_DEPTH {
                        return Err(PolicyEngineError::CompilationError(format!(
                            "Rule expression exceeds maximum nesting depth of \
                             {MAX_RULE_NESTING_DEPTH}"
                        )));
                    }
                }
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }

        Ok(())
    }

    /// Evaluates the parsed AST strictly against JSON environment to enforce fail-closed semantics
    /// for missing keys, out-of-bounds indices, unsupported operations, and resource budgets.
    fn eval_and_check_ast(
        ided_expr: &cel_parser::ast::IdedExpr,
        env: &AstEnv,
        depth: usize,
        iter_budget: &mut usize,
    ) -> Result<JsonValue, PolicyEngineError> {
        use cel_parser::ast::{EntryExpr, Expr};
        use cel_parser::reference::Val;

        // AUDIT-M03-005 defense-in-depth: bound our own recursion regardless of
        // what the parser accepted.
        if depth > MAX_AST_RECURSION_DEPTH {
            return Err(PolicyEngineError::EvaluationError(format!(
                "AST recursion depth exceeds evaluation budget ({MAX_AST_RECURSION_DEPTH})"
            )));
        }

        match &ided_expr.expr {
            Expr::Unspecified => Ok(JsonValue::Null),
            Expr::Literal(val) => match val {
                Val::String(s) => Ok(JsonValue::String(s.clone())),
                Val::Boolean(b) => Ok(JsonValue::Bool(*b)),
                Val::Int(i) => Ok(JsonValue::Number((*i).into())),
                Val::UInt(u) => Ok(JsonValue::Number((*u).into())),
                Val::Double(d) => {
                    if let Some(n) = serde_json::Number::from_f64(*d) {
                        Ok(JsonValue::Number(n))
                    } else {
                        Ok(JsonValue::Null)
                    }
                }
                Val::Bytes(b) => {
                    let elems = b
                        .iter()
                        .map(|byte| JsonValue::Number((*byte).into()))
                        .collect();
                    Ok(JsonValue::Array(elems))
                }
                Val::Null => Ok(JsonValue::Null),
            },
            Expr::Ident(name) => {
                if let Some(val) = env.get(name) {
                    Ok(val.clone())
                } else {
                    Err(PolicyEngineError::EvaluationError(format!(
                        "NoSuchKey(\"{name}\")"
                    )))
                }
            }
            Expr::Select(select) => {
                let target =
                    Self::eval_and_check_ast(&select.operand, env, depth + 1, iter_budget)?;
                if select.test {
                    // has(target.field)
                    match target {
                        JsonValue::Object(map) => {
                            Ok(JsonValue::Bool(map.contains_key(&select.field)))
                        }
                        _ => Ok(JsonValue::Bool(false)),
                    }
                } else {
                    match target {
                        JsonValue::Object(map) => {
                            if let Some(val) = map.get(&select.field) {
                                Ok(val.clone())
                            } else {
                                Err(PolicyEngineError::EvaluationError(format!(
                                    "NoSuchKey(\"{}\")",
                                    select.field
                                )))
                            }
                        }
                        _ => Err(PolicyEngineError::EvaluationError(format!(
                            "NoSuchKey(\"{}\")",
                            select.field
                        ))),
                    }
                }
            }
            Expr::Call(call) => {
                let func_name = call.func_name.as_str();

                if func_name == "_[_]" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid index call args length".into(),
                        ));
                    }
                    let target =
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let idx_val =
                        Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;

                    match target {
                        JsonValue::Object(map) => match idx_val {
                            JsonValue::String(k) => {
                                if let Some(v) = map.get(&k) {
                                    Ok(v.clone())
                                } else {
                                    Err(PolicyEngineError::EvaluationError(format!(
                                        "NoSuchKey(\"{k}\")"
                                    )))
                                }
                            }
                            _ => Err(PolicyEngineError::CompilationError(
                                "Map bracket index must evaluate to a string".into(),
                            )),
                        },
                        JsonValue::Array(arr) => {
                            let idx = Self::parse_container_index(&idx_val, "Array")?;
                            if idx < arr.len() {
                                Ok(arr[idx].clone())
                            } else {
                                Err(PolicyEngineError::EvaluationError(format!(
                                    "IndexOutOfBounds({idx})"
                                )))
                            }
                        }
                        JsonValue::String(s) => {
                            let idx = Self::parse_container_index(&idx_val, "String")?;

                            // SECURITY (AUDIT-W4-CEL-103): exact fail-closed
                            // contract for string indexing. Indexing is defined
                            // ONLY for in-range ASCII positions; anything else fails closed.
                            if idx >= s.len()
                                || !s.is_char_boundary(idx)
                                || !s.as_bytes()[idx].is_ascii()
                            {
                                return Err(PolicyEngineError::EvaluationError(format!(
                                    "StringIndexUndefined({idx}): string indexing is only \
                                     defined for in-range single-byte character positions"
                                )));
                            }
                            Ok(JsonValue::String((s.as_bytes()[idx] as char).to_string()))
                        }
                        _ => Err(PolicyEngineError::EvaluationError(
                            "Cannot index into non-container type".into(),
                        )),
                    }
                } else if func_name == "_&&_" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid && call args length".into(),
                        ));
                    }
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    if lhs == JsonValue::Bool(false) {
                        Ok(JsonValue::Bool(false))
                    } else if lhs == JsonValue::Bool(true) {
                        let rhs =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        if let JsonValue::Bool(b) = rhs {
                            Ok(JsonValue::Bool(b))
                        } else {
                            Ok(rhs)
                        }
                    } else {
                        let _ =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        Ok(JsonValue::Bool(false))
                    }
                } else if func_name == "_||_" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid || call args length".into(),
                        ));
                    }
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    if lhs == JsonValue::Bool(true) {
                        Ok(JsonValue::Bool(true))
                    } else if lhs == JsonValue::Bool(false) {
                        let rhs =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        if let JsonValue::Bool(b) = rhs {
                            Ok(JsonValue::Bool(b))
                        } else {
                            Ok(rhs)
                        }
                    } else {
                        let _ =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        Ok(JsonValue::Bool(true))
                    }
                } else if func_name == "!_" {
                    if call.args.len() != 1 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid ! call args length".into(),
                        ));
                    }
                    let arg = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    if let JsonValue::Bool(b) = arg {
                        Ok(JsonValue::Bool(!b))
                    } else {
                        Ok(JsonValue::Null)
                    }
                } else if func_name == "_?_:_" {
                    if call.args.len() != 3 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid ternary call args length".into(),
                        ));
                    }
                    let cond =
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    if cond == JsonValue::Bool(true) {
                        Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)
                    } else if cond == JsonValue::Bool(false) {
                        Self::eval_and_check_ast(&call.args[2], env, depth + 1, iter_budget)
                    } else {
                        let _ =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        let _ =
                            Self::eval_and_check_ast(&call.args[2], env, depth + 1, iter_budget)?;
                        Ok(JsonValue::Null)
                    }
                } else if func_name == "_==_" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid == call args length".into(),
                        ));
                    }
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    Ok(JsonValue::Bool(lhs == rhs))
                } else if func_name == "_!=_" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid != call args length".into(),
                        ));
                    }
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    Ok(JsonValue::Bool(lhs != rhs))
                } else if matches!(func_name, "_<_" | "_<=_" | "_>_" | "_>=_") {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid ordering operator args length".into(),
                        ));
                    }
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    match (&lhs, &rhs) {
                        (JsonValue::Number(n1), JsonValue::Number(n2)) => {
                            if let (Some(i1), Some(i2)) = (n1.as_i64(), n2.as_i64()) {
                                let res = match func_name {
                                    "_<_" => i1 < i2,
                                    "_<=_" => i1 <= i2,
                                    "_>_" => i1 > i2,
                                    "_>=_" => i1 >= i2,
                                    _ => false,
                                };
                                Ok(JsonValue::Bool(res))
                            } else if let (Some(f1), Some(f2)) = (n1.as_f64(), n2.as_f64()) {
                                let res = match func_name {
                                    "_<_" => f1 < f2,
                                    "_<=_" => f1 <= f2,
                                    "_>_" => f1 > f2,
                                    "_>=_" => f1 >= f2,
                                    _ => false,
                                };
                                Ok(JsonValue::Bool(res))
                            } else {
                                Ok(JsonValue::Null)
                            }
                        }
                        _ => Err(PolicyEngineError::EvaluationError(format!(
                            "Ordering comparison '{func_name}' requires numeric operands \
                             (lexicographic string ordering is not permitted), got: {lhs:?} vs {rhs:?}"
                        ))),
                    }
                } else if matches!(func_name, "_+_" | "_-_" | "_*_" | "_/_" | "_%_") {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(format!(
                            "Arithmetic operator '{func_name}' requires 2 arguments"
                        )));
                    }
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    match (&lhs, &rhs) {
                        (JsonValue::Number(n1), JsonValue::Number(n2)) => {
                            if let (Some(i1), Some(i2)) = (n1.as_i64(), n2.as_i64()) {
                                let res = match func_name {
                                    "_+_" => i1.checked_add(i2).ok_or_else(|| {
                                        PolicyEngineError::EvaluationError(
                                            "Integer addition overflow".into(),
                                        )
                                    })?,
                                    "_-_" => i1.checked_sub(i2).ok_or_else(|| {
                                        PolicyEngineError::EvaluationError(
                                            "Integer subtraction underflow".into(),
                                        )
                                    })?,
                                    "_*_" => i1.checked_mul(i2).ok_or_else(|| {
                                        PolicyEngineError::EvaluationError(
                                            "Integer multiplication overflow".into(),
                                        )
                                    })?,
                                    "_/_" => {
                                        if i2 == 0 {
                                            return Err(PolicyEngineError::EvaluationError(
                                                "Division by zero".into(),
                                            ));
                                        }
                                        i1 / i2
                                    }
                                    "_%_" => {
                                        if i2 == 0 {
                                            return Err(PolicyEngineError::EvaluationError(
                                                "Modulo by zero".into(),
                                            ));
                                        }
                                        i1 % i2
                                    }
                                    _ => unreachable!(),
                                };
                                Ok(JsonValue::Number(res.into()))
                            } else if let (Some(f1), Some(f2)) = (n1.as_f64(), n2.as_f64()) {
                                let res = match func_name {
                                    "_+_" => f1 + f2,
                                    "_-_" => f1 - f2,
                                    "_*_" => f1 * f2,
                                    "_/_" => {
                                        if f2 == 0.0 {
                                            return Err(PolicyEngineError::EvaluationError(
                                                "Division by zero".into(),
                                            ));
                                        }
                                        f1 / f2
                                    }
                                    "_%_" => {
                                        if f2 == 0.0 {
                                            return Err(PolicyEngineError::EvaluationError(
                                                "Modulo by zero".into(),
                                            ));
                                        }
                                        f1 % f2
                                    }
                                    _ => unreachable!(),
                                };
                                serde_json::Number::from_f64(res)
                                    .map(JsonValue::Number)
                                    .ok_or_else(|| {
                                        PolicyEngineError::EvaluationError(
                                            "Float calculation resulted in NaN/Infinite".into(),
                                        )
                                    })
                            } else {
                                Err(PolicyEngineError::EvaluationError(format!(
                                    "Arithmetic operator '{func_name}' unsupported numeric types: {lhs:?} vs {rhs:?}"
                                )))
                            }
                        }
                        (JsonValue::String(s1), JsonValue::String(s2)) if func_name == "_+_" => {
                            Ok(JsonValue::String(format!("{}{}", s1, s2)))
                        }
                        (JsonValue::Array(a1), JsonValue::Array(a2)) if func_name == "_+_" => {
                            let mut combined = a1.clone();
                            combined.extend(a2.iter().cloned());
                            Ok(JsonValue::Array(combined))
                        }
                        _ => Err(PolicyEngineError::EvaluationError(format!(
                            "Arithmetic operator '{func_name}' requires numeric operands, got: {lhs:?} vs {rhs:?}"
                        ))),
                    }
                } else if func_name == "matches" {
                    let (target, pattern) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    } else if call.args.len() == 2 {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    } else {
                        return Err(PolicyEngineError::CompilationError(
                            "matches requires 2 arguments".into(),
                        ));
                    };
                    if let (JsonValue::String(s), JsonValue::String(pat)) = (target, pattern) {
                        if pat.len() > MAX_REGEX_PATTERN_CHARS {
                            return Err(PolicyEngineError::EvaluationError(format!(
                                "Regex pattern length ({}) exceeds maximum allowed limit ({})",
                                pat.len(),
                                MAX_REGEX_PATTERN_CHARS
                            )));
                        }
                        let re = RegexBuilder::new(&pat)
                            .size_limit(MAX_REGEX_COMPILED_SIZE_BYTES)
                            .dfa_size_limit(MAX_REGEX_COMPILED_SIZE_BYTES)
                            .build()
                            .map_err(|e| {
                                PolicyEngineError::EvaluationError(format!(
                                    "Invalid regex in matches: {}",
                                    e
                                ))
                            })?;
                        Ok(JsonValue::Bool(re.is_match(&s)))
                    } else {
                        Ok(JsonValue::Bool(false))
                    }
                } else if func_name == "contains" {
                    let (target, search) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let s_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, s_val)
                    } else if call.args.len() == 2 {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let s_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, s_val)
                    } else {
                        return Err(PolicyEngineError::CompilationError(
                            "contains requires 2 arguments".into(),
                        ));
                    };
                    match (target, search) {
                        (JsonValue::String(s), JsonValue::String(sub)) => {
                            Ok(JsonValue::Bool(s.contains(&sub)))
                        }
                        (JsonValue::Array(arr), elem) => Ok(JsonValue::Bool(arr.contains(&elem))),
                        _ => Ok(JsonValue::Bool(false)),
                    }
                } else if func_name == "startsWith" {
                    let (target, prefix) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    } else if call.args.len() == 2 {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    } else {
                        return Err(PolicyEngineError::CompilationError(
                            "startsWith requires 2 arguments".into(),
                        ));
                    };
                    if let (JsonValue::String(s), JsonValue::String(pre)) = (target, prefix) {
                        Ok(JsonValue::Bool(s.starts_with(&pre)))
                    } else {
                        Ok(JsonValue::Bool(false))
                    }
                } else if func_name == "endsWith" {
                    let (target, suffix) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let s_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, s_val)
                    } else if call.args.len() == 2 {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    } else {
                        return Err(PolicyEngineError::CompilationError(
                            "endsWith requires 2 arguments".into(),
                        ));
                    };
                    if let (JsonValue::String(s), JsonValue::String(suf)) = (target, suffix) {
                        Ok(JsonValue::Bool(s.ends_with(&suf)))
                    } else {
                        Ok(JsonValue::Bool(false))
                    }
                } else if func_name == "_in_" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid in call args length".into(),
                        ));
                    }
                    let item =
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let container =
                        Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    match container {
                        JsonValue::Array(arr) => Ok(JsonValue::Bool(arr.contains(&item))),
                        JsonValue::Object(map) => {
                            if let JsonValue::String(k) = item {
                                Ok(JsonValue::Bool(map.contains_key(&k)))
                            } else {
                                Ok(JsonValue::Bool(false))
                            }
                        }
                        _ => Ok(JsonValue::Bool(false)),
                    }
                } else if func_name == "size" {
                    let target = if let Some(t) = &call.target {
                        Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?
                    } else if !call.args.is_empty() {
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?
                    } else {
                        return Err(PolicyEngineError::CompilationError(
                            "size requires an argument".into(),
                        ));
                    };
                    let len = match target {
                        JsonValue::Array(arr) => arr.len() as i64,
                        JsonValue::String(s) => s.len() as i64,
                        JsonValue::Object(map) => map.len() as i64,
                        _ => 0,
                    };
                    Ok(JsonValue::Number(len.into()))
                } else if func_name == "check_decimals" {
                    if call.args.len() != 2 {
                        return Err(PolicyEngineError::CompilationError(
                            "check_decimals requires 2 arguments".into(),
                        ));
                    }
                    let amt = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let places =
                        Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    if let (JsonValue::String(s), JsonValue::Number(n)) = (amt, places)
                        && let Some(p) = n.as_i64()
                    {
                        if (0..=18).contains(&p)
                            && let Ok(dec) = Decimal::from_str(&s)
                        {
                            return Ok(JsonValue::Bool(dec.scale() <= p as u32));
                        }
                    }
                    Ok(JsonValue::Bool(false))
                } else if func_name == "@not_strictly_false" {
                    if call.args.len() != 1 {
                        return Err(PolicyEngineError::CompilationError(
                            "@not_strictly_false requires 1 argument".into(),
                        ));
                    }
                    let val = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    match val {
                        JsonValue::Bool(b) => Ok(JsonValue::Bool(b)),
                        _ => Ok(val),
                    }
                } else {
                    return Err(PolicyEngineError::EvaluationError(format!(
                        "unknown or unsupported CEL function: '{}'",
                        func_name
                    )));
                }
            }
            Expr::List(list) => {
                let mut elements = Vec::with_capacity(list.elements.len());
                for elem in &list.elements {
                    elements.push(Self::eval_and_check_ast(elem, env, depth + 1, iter_budget)?);
                }
                Ok(JsonValue::Array(elements))
            }
            Expr::Map(map) => {
                let mut obj = serde_json::Map::with_capacity(map.entries.len());
                for entry in &map.entries {
                    if let EntryExpr::MapEntry(me) = &entry.expr {
                        let key_val =
                            Self::eval_and_check_ast(&me.key, env, depth + 1, iter_budget)?;
                        let val = Self::eval_and_check_ast(&me.value, env, depth + 1, iter_budget)?;
                        if let JsonValue::String(k) = key_val {
                            obj.insert(k, val);
                        }
                    }
                }
                Ok(JsonValue::Object(obj))
            }
            Expr::Comprehension(comp) => {
                let range_val =
                    Self::eval_and_check_ast(&comp.iter_range, env, depth + 1, iter_budget)?;
                // AUDIT-M03-007 / AUDIT-M03-008: cel-interpreter 0.10.0 supports
                // ONLY List and Map ranges: every other range type ends in an
                // uncatchable `todo!()` panic (objects.rs), and Map ranges
                // iterate a RandomState HashMap whose order rotates per
                // instance (non-deterministic verdicts). Both violate the
                // fail-closed and determinism invariants, therefore ANY
                // non-array range is rejected here before reaching the
                // interpreter. Legitimate rules comprehend over arrays.
                let arr = match range_val {
                    JsonValue::Array(arr) => arr,
                    JsonValue::Object(_) => {
                        return Err(PolicyEngineError::EvaluationError(
                            "cannot iterate non-array comprehension range (map ranges are \
                             unsupported because key iteration order is non-deterministic)"
                                .into(),
                        ));
                    }
                    other => {
                        let type_name = match other {
                            JsonValue::Null => "null",
                            JsonValue::Bool(_) => "boolean",
                            JsonValue::Number(_) => "number",
                            JsonValue::String(_) => "string",
                            _ => "unknown",
                        };
                        return Err(PolicyEngineError::EvaluationError(format!(
                            "cannot iterate non-array comprehension range (got {type_name})"
                        )));
                    }
                };

                let mut accu =
                    Self::eval_and_check_ast(&comp.accu_init, env, depth + 1, iter_budget)?;
                for item in &arr {
                    // AUDIT-M03-005: Enforce a hard total-iteration budget.
                    if *iter_budget == 0 {
                        return Err(PolicyEngineError::EvaluationError(
                            "CEL comprehension iteration budget exceeded".into(),
                        ));
                    }
                    *iter_budget -= 1;

                    let env_iter = AstEnv::Scope {
                        parent: env,
                        var_name: &comp.iter_var,
                        var_value: item,
                    };
                    let loop_env = AstEnv::Scope {
                        parent: &env_iter,
                        var_name: &comp.accu_var,
                        var_value: &accu,
                    };

                    let cond = Self::eval_and_check_ast(
                        &comp.loop_cond,
                        &loop_env,
                        depth + 1,
                        iter_budget,
                    )?;
                    if cond == JsonValue::Bool(false) {
                        break;
                    }

                    accu = Self::eval_and_check_ast(
                        &comp.loop_step,
                        &loop_env,
                        depth + 1,
                        iter_budget,
                    )?;
                }

                let final_env = AstEnv::Scope {
                    parent: env,
                    var_name: &comp.accu_var,
                    var_value: &accu,
                };
                Self::eval_and_check_ast(&comp.result, &final_env, depth + 1, iter_budget)
            }
            // SECURITY (AUDIT-W4-CEL-101): message/struct literals (`T{...}`)
            // previously fell through the catch-all WITHOUT visiting any
            // child, so `Program::execute` later hit the third-party
            // interpreter's uncatchable `todo!("Support structs!")`
            // (cel-interpreter objects.rs) — a process abort during routine
            // voucher validation. Fail closed with a normal error instead.
            Expr::Struct(_) => Err(PolicyEngineError::EvaluationError(
                "Message/struct literals are not supported by the policy engine".into(),
            )),
        }
    }

    /// Helper to parse integer index from a JsonValue for array/string indexing.
    fn parse_container_index(
        val: &JsonValue,
        container_type: &str,
    ) -> Result<usize, PolicyEngineError> {
        match val {
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    if i < 0 {
                        return Err(PolicyEngineError::EvaluationError(format!(
                            "IndexOutOfBounds({i})"
                        )));
                    }
                    Ok(i as usize)
                } else if let Some(u) = n.as_u64() {
                    Ok(u as usize)
                } else {
                    Err(PolicyEngineError::CompilationError(format!(
                        "{container_type} index must be an integer"
                    )))
                }
            }
            _ => Err(PolicyEngineError::CompilationError(format!(
                "{container_type} index must be an integer"
            ))),
        }
    }

    /// Recursively converts `serde_json::Value` to `cel_interpreter::Value`
    fn json_to_cel(json: &JsonValue) -> Result<Value, PolicyEngineError> {
        match json {
            JsonValue::Null => Ok(Value::Null),
            JsonValue::Bool(b) => Ok(Value::Bool(*b)),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Value::Int(i))
                } else if let Some(u) = n.as_u64() {
                    // CEL natively supports UInt (u64) for large positive limits
                    Ok(Value::UInt(u))
                } else if let Some(f) = n.as_f64() {
                    Ok(Value::Float(f))
                } else {
                    Err(PolicyEngineError::TypeMismatch(
                        "Unsupported number type".into(),
                    ))
                }
            }
            JsonValue::String(s) => Ok(Value::String(s.clone().into())),
            JsonValue::Array(arr) => {
                let mut cel_arr = Vec::new();
                for item in arr {
                    cel_arr.push(Self::json_to_cel(item)?);
                }
                Ok(Value::List(cel_arr.into()))
            }
            JsonValue::Object(obj) => {
                let mut cel_map: HashMap<String, Value> = HashMap::new();
                for (k, v) in obj {
                    cel_map.insert(k.clone(), Self::json_to_cel(v)?);
                }
                Ok(Value::Map(cel_map.into()))
            }
        }
    }

    /// Registers the custom functions needed for checking domains (like Decimal checks)
    fn register_custom_functions(context: &mut Context) {
        // Implementation of the custom function specified in .dev/Business Rules Engines.md
        context.add_function(
            "check_decimals",
            |amount_str: std::sync::Arc<String>, max_places: i64| -> bool {
                if !(0..=18).contains(&max_places) {
                    return false;
                }
                if let Ok(dec) = Decimal::from_str(&amount_str) {
                    return dec.scale() <= max_places as u32;
                }
                false
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_evaluate_dynamic_rules_cel_engine_core() {
        let voucher_json = json!({
            "nominal_value": {
                "amount": "50.000",
                "unit": "Minuto"
            },
            "signatures": [
                { "role": "creator" },
                { "role": "guarantor", "details": { "gender": "1" } },
                { "role": "guarantor", "details": { "gender": "2" } }
            ]
        });

        // Basic object access
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(
                "Voucher.nominal_value.unit == 'Minuto'",
                &voucher_json,
                None
            ),
            Ok(true)
        );

        // Test the injected custom function check_decimals
        // 50.000 has 3 decimal places
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(
                "check_decimals(Voucher.nominal_value.amount, 3)",
                &voucher_json,
                None
            ),
            Ok(true)
        );
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(
                "check_decimals(Voucher.nominal_value.amount, 2)",
                &voucher_json,
                None
            ),
            Ok(false) // Fails correctly because 3 > 2
        );
    }
}
