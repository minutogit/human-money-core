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
const MAX_AST_RECURSION_DEPTH: usize = 64;

/// Maximum total comprehension iterations per rule evaluation.
/// Comfortably covers a full-depth voucher chain (`MAX_PATH_DEPTH + 1 = 257`)
/// while capping quadratic blowup on maliciously nested lists.
const MAX_COMPREHENSION_ITERATIONS: usize = 512;

/// Maximum total operator / field-select tokens in a single rule expression.
/// Prevents unparenthesized left-recursive chains (`1+1+...`, `a.b.c...`) from
/// recursing `cel-parser` beyond `MAX_AST_RECURSION_DEPTH`.
const MAX_RULE_OPERATOR_TOKENS: usize = 64;

/// Maximum byte size of an intermediate or concatenated CEL string value.
const MAX_CEL_STRING_BYTES: usize = 65_536;

/// Maximum number of elements in an intermediate or concatenated CEL array value.
const MAX_CEL_ARRAY_LEN: usize = 1024;

/// Maximum cumulative estimated byte budget for intermediate CEL composite values.
const MAX_CEL_VALUE_BYTES: usize = 262_144;

/// Maximum characters accepted for a regex pattern in CEL `matches` (ReDoS prevention).
const MAX_REGEX_PATTERN_CHARS: usize = 128;

/// Maximum compiled size in bytes for a regex in CEL `matches` (memory exhaustion prevention).
const MAX_REGEX_COMPILED_SIZE_BYTES: usize = 2048;

#[derive(Clone, Copy)]
enum CelNum {
    Int(i64),
    UInt(u64),
    Float(f64),
}

/// Lightweight, zero-heap lexical environment for AST pre-checks.
/// Eliminates HashMap allocations and cloning of voucher trees.
enum AstEnv<'a> {
    Root {
        voucher: &'a JsonValue,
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
            AstEnv::Root { voucher } => match name {
                "Voucher" => Some(voucher),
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
    /// Checks static expression budgets, compiles & parses `expression` while shielding callers
    /// from internal `antlr4rust`/`cel-parser` panics on malformed tokens, and validates the AST.
    fn compile_and_validate_ast(
        expression: &str,
    ) -> Result<(Program, cel_parser::Expression), PolicyEngineError> {
        Self::check_expression_budget(expression)?;

        let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let program = Program::compile(expression)
                .map_err(|e| PolicyEngineError::CompilationError(format!("{:?}", e)))?;
            let ast = cel_parser::Parser::new()
                .parse(expression)
                .map_err(|e| PolicyEngineError::CompilationError(format!("{:?}", e)))?;
            Ok::<_, PolicyEngineError>((program, ast))
        }))
        .map_err(|_| {
            PolicyEngineError::CompilationError(
                "CEL parser aborted on malformed syntax or invalid tokens".into(),
            )
        })??;

        // S03-F3: statically validate the entire AST (including short-circuited
        // branches) before execution so unsupported syntax/types cannot hide
        // behind dead branches.
        Self::validate_ast_static(&parsed.1, 0)?;
        Ok(parsed)
    }

    /// Evaluates a single CEL expression against the provided voucher JSON state.
    pub fn evaluate_rule(
        expression: &str,
        voucher_state: &JsonValue,
    ) -> Result<bool, PolicyEngineError> {
        let (program, ast) = Self::compile_and_validate_ast(expression)?;

        let env = AstEnv::Root {
            voucher: voucher_state,
        };

        // Run AST strict pre-check (validates missing keys, OOB indices,
        // short-circuit paths, and exact type/numeric parity) under a hard
        // comprehension-iteration budget.
        let mut iteration_budget = MAX_COMPREHENSION_ITERATIONS;
        let pre_val = Self::eval_and_check_ast(&ast, &env, 0, &mut iteration_budget)?;
        let JsonValue::Bool(pre_bool) = pre_val else {
            return Err(PolicyEngineError::TypeMismatch(
                "Expression did not evaluate to a boolean".into(),
            ));
        };

        let mut context = Context::default();

        let v_val = Self::json_to_cel(voucher_state)?;
        let _ = context.add_variable("Voucher", v_val);

        // Register custom functions
        Self::register_custom_functions(&mut context);

        let result = program
            .execute(&context)
            .map_err(|e| PolicyEngineError::EvaluationError(format!("{:?}", e)))?;

        match result {
            Value::Bool(b) if b == pre_bool => Ok(b),
            Value::Bool(_) => Err(PolicyEngineError::EvaluationError(
                "Policy evaluator divergence detected".into(),
            )),
            _ => Err(PolicyEngineError::TypeMismatch(
                "Expression did not evaluate to a boolean".into(),
            )),
        }
    }

    /// Validates CEL syntax and enforces the static expression length, nesting,
    /// and AST recursion/construct budgets before invoking `cel_interpreter::Program::compile`.
    pub fn validate_cel_syntax(expression: &str) -> Result<(), PolicyEngineError> {
        Self::compile_and_validate_ast(expression).map(|_| ())
    }

    fn validate_cel_escape(bytes: &[u8], i: &mut usize) -> Result<(), PolicyEngineError> {
        *i += 1;
        if *i >= bytes.len() {
            return Err(PolicyEngineError::CompilationError(
                "Unterminated escape in string literal".into(),
            ));
        }
        match bytes[*i] {
            b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' | b'"' | b'\'' | b'\\' | b'?' | b'`' => {
                *i += 1;
                Ok(())
            }
            b'x' | b'X' => {
                if bytes
                    .get(*i + 1..*i + 3)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
                {
                    *i += 3;
                    Ok(())
                } else {
                    Err(PolicyEngineError::CompilationError(
                        "Invalid hex escape sequence in string literal".into(),
                    ))
                }
            }
            b'u' => {
                if bytes
                    .get(*i + 1..*i + 5)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
                {
                    *i += 5;
                    Ok(())
                } else {
                    Err(PolicyEngineError::CompilationError(
                        "Invalid \\u escape sequence in string literal".into(),
                    ))
                }
            }
            b'U' => {
                if bytes
                    .get(*i + 1..*i + 9)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
                {
                    *i += 9;
                    Ok(())
                } else {
                    Err(PolicyEngineError::CompilationError(
                        "Invalid \\U escape sequence in string literal".into(),
                    ))
                }
            }
            b'0'..=b'3' => {
                if bytes
                    .get(*i + 1..*i + 3)
                    .is_some_and(|s| s.iter().all(|b| matches!(b, b'0'..=b'7')))
                {
                    *i += 3;
                    Ok(())
                } else {
                    Err(PolicyEngineError::CompilationError(
                        "Invalid octal escape sequence in string literal".into(),
                    ))
                }
            }
            _ => Err(PolicyEngineError::CompilationError(
                "Invalid escape sequence in string literal".into(),
            )),
        }
    }

    fn scan_cel_string(
        _expression: &str,
        bytes: &[u8],
        idx: &mut usize,
        is_raw: bool,
    ) -> Result<(), PolicyEngineError> {
        let mut i = *idx;
        let q = bytes[i];
        let is_triple = bytes.get(i..i + 3) == Some(&[q, q, q]);

        if is_triple {
            i += 3;
            let mut closed = false;
            while i < bytes.len() {
                if !is_raw && bytes[i] == b'\\' {
                    Self::validate_cel_escape(bytes, &mut i)?;
                    continue;
                }
                if bytes.get(i..i + 3) == Some(&[q, q, q]) {
                    i += 3;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(PolicyEngineError::CompilationError(
                    "Unterminated triple-quoted string literal".into(),
                ));
            }
        } else {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if !is_raw && bytes[i] == b'\\' {
                    Self::validate_cel_escape(bytes, &mut i)?;
                    continue;
                }
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    return Err(PolicyEngineError::CompilationError(
                        "Unterminated single-line string literal".into(),
                    ));
                }
                if bytes[i] == q {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(PolicyEngineError::CompilationError(
                    "Unterminated string literal".into(),
                ));
            }
        }
        *idx = i;
        Ok(())
    }

    /// AUDIT-M03-005 / S03-F1 / S03-R1: cheap lexer-accurate static budget scan over the raw
    /// expression string, executed in a single pass BEFORE `Program::compile`.
    /// Bounds expression length, structural bracket nesting, ternary depth, and operator chain
    /// length while validating `//` comments, backtick-escaped identifiers (`` `...` ``),
    /// numeric tokens, raw strings (`r'...'`, `r"..."`, `br'...'`, `rb'...'`), triple-quoted
    /// strings (`'''...'''`, `"""..."""`), and standard escaped strings against `CEL.g4`.
    fn check_expression_budget(expression: &str) -> Result<(), PolicyEngineError> {
        if expression.chars().count() > MAX_RULE_EXPRESSION_CHARS {
            return Err(PolicyEngineError::CompilationError(format!(
                "Rule expression exceeds maximum length of {MAX_RULE_EXPRESSION_CHARS} characters"
            )));
        }

        let bytes = expression.as_bytes();
        let mut i = 0usize;
        let mut depth = 0usize;
        let mut ternary_count = 0usize;
        let mut op_count = 0usize;
        let mut prev_token_was_ident = false;

        while i < bytes.len() {
            // Skip ASCII whitespace without changing `prev_token_was_ident` (allows `func ()`).
            if bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }

            // Skip CEL line comments (`// ... \n`) without altering quote state.
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }

            // Validate backtick-escaped identifiers (`...`) strictly against `CEL.g4` (`ESC_IDENTIFIER`).
            if bytes[i] == b'`' {
                i += 1;
                let start = i;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        if i == start {
                            return Err(PolicyEngineError::CompilationError(
                                "Empty backtick identifier".into(),
                            ));
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    if !(bytes[i].is_ascii_alphanumeric()
                        || matches!(bytes[i], b'_' | b'.' | b'-' | b'/' | b' '))
                    {
                        return Err(PolicyEngineError::CompilationError(
                            "Invalid character in backtick identifier".into(),
                        ));
                    }
                    i += 1;
                }
                if !closed {
                    return Err(PolicyEngineError::CompilationError(
                        "Unterminated backtick identifier".into(),
                    ));
                }
                prev_token_was_ident = true;
                continue;
            }

            // Consume numeric literals so preceding digits (e.g. `1r'\'`) do not get glued onto
            // a standalone `r`/`br` raw string prefix.
            if bytes[i].is_ascii_digit() {
                if bytes[i] == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                    i += 2;
                    while bytes.get(i).is_some_and(|b| b.is_ascii_hexdigit()) {
                        i += 1;
                    }
                    if matches!(bytes.get(i), Some(b'u' | b'U')) {
                        i += 1;
                    }
                } else {
                    while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
                        i += 1;
                    }
                    let mut is_float = false;
                    if bytes.get(i) == Some(&b'.')
                        && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit())
                    {
                        is_float = true;
                        i += 1;
                        while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
                            i += 1;
                        }
                    }
                    if matches!(bytes.get(i), Some(b'e' | b'E')) {
                        let exp_digit_pos = if matches!(bytes.get(i + 1), Some(b'+' | b'-')) {
                            i + 2
                        } else {
                            i + 1
                        };
                        if bytes.get(exp_digit_pos).is_some_and(|b| b.is_ascii_digit()) {
                            is_float = true;
                            i = exp_digit_pos;
                            while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
                                i += 1;
                            }
                        }
                    }
                    if !is_float && matches!(bytes.get(i), Some(b'u' | b'U')) {
                        i += 1;
                    }
                }
                prev_token_was_ident = false;
                continue;
            }

            // Consume ASCII identifiers and check whether an immediately following quote uses
            // standalone `(b|B)?(r|R)` / `(r|R)(b|B)` raw-string prefix semantics.
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while bytes
                    .get(i)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    i += 1;
                }
                if matches!(bytes.get(i), Some(b'\'' | b'"')) {
                    let is_raw = matches!(
                        &bytes[start..i],
                        [b'r' | b'R'] | [b'b' | b'B', b'r' | b'R'] | [b'r' | b'R', b'b' | b'B']
                    );
                    Self::scan_cel_string(expression, bytes, &mut i, is_raw)?;
                    prev_token_was_ident = false;
                } else {
                    prev_token_was_ident = true;
                }
                continue;
            }

            if bytes[i] == b'\'' || bytes[i] == b'"' {
                Self::scan_cel_string(expression, bytes, &mut i, false)?;
                prev_token_was_ident = false;
                continue;
            }

            if matches!(
                bytes.get(i..i + 2),
                Some(b"&&" | b"||" | b"==" | b"!=" | b"<=" | b">=")
            ) {
                op_count += 1;
                if op_count > MAX_RULE_OPERATOR_TOKENS {
                    return Err(PolicyEngineError::CompilationError(format!(
                        "Rule expression exceeds maximum operator count of {MAX_RULE_OPERATOR_TOKENS}"
                    )));
                }
                prev_token_was_ident = false;
                i += 2;
                continue;
            }

            match bytes[i] {
                b'(' | b'[' | b'{' => {
                    if bytes[i] == b'(' && !prev_token_was_ident {
                        let mut k = i + 1;
                        while k < bytes.len() {
                            if bytes[k].is_ascii_whitespace() {
                                k += 1;
                            } else if bytes[k] == b'/' && bytes.get(k + 1) == Some(&b'/') {
                                k += 2;
                                while k < bytes.len() && bytes[k] != b'\n' {
                                    k += 1;
                                }
                            } else {
                                break;
                            }
                        }
                        if bytes.get(k) == Some(&b')') {
                            return Err(PolicyEngineError::CompilationError(
                                "Empty parenthesized expression '()' is not allowed".into(),
                            ));
                        }
                    }
                    depth += 1;
                    if depth + ternary_count > MAX_RULE_NESTING_DEPTH {
                        return Err(PolicyEngineError::CompilationError(format!(
                            "Rule expression exceeds maximum nesting depth of \
                             {MAX_RULE_NESTING_DEPTH}"
                        )));
                    }
                }
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b'?' => {
                    ternary_count += 1;
                    op_count += 1;
                    if depth + ternary_count > MAX_RULE_NESTING_DEPTH {
                        return Err(PolicyEngineError::CompilationError(format!(
                            "Rule expression exceeds maximum nesting depth of \
                             {MAX_RULE_NESTING_DEPTH}"
                        )));
                    }
                    if op_count > MAX_RULE_OPERATOR_TOKENS {
                        return Err(PolicyEngineError::CompilationError(format!(
                            "Rule expression exceeds maximum operator count of \
                             {MAX_RULE_OPERATOR_TOKENS}"
                        )));
                    }
                }
                b'.' | b'+' | b'-' | b'*' | b'/' | b'%' | b'<' | b'>' | b'!' => {
                    op_count += 1;
                    if op_count > MAX_RULE_OPERATOR_TOKENS {
                        return Err(PolicyEngineError::CompilationError(format!(
                            "Rule expression exceeds maximum operator count of \
                             {MAX_RULE_OPERATOR_TOKENS}"
                        )));
                    }
                }
                _ => {}
            }
            prev_token_was_ident = false;
            i += 1;
        }

        Ok(())
    }

    fn check_json_value_size(
        val: &JsonValue,
        max_bytes: usize,
    ) -> Result<usize, PolicyEngineError> {
        let mut total = 0usize;
        let mut stack = vec![val];
        while let Some(v) = stack.pop() {
            match v {
                JsonValue::String(s) => {
                    if s.len() > MAX_CEL_STRING_BYTES {
                        return Err(PolicyEngineError::EvaluationError(format!(
                            "CEL string value exceeds maximum allowed size ({MAX_CEL_STRING_BYTES} bytes)"
                        )));
                    }
                    total = total.saturating_add(32).saturating_add(s.len());
                }
                JsonValue::Array(arr) => {
                    if arr.len() > MAX_CEL_ARRAY_LEN {
                        return Err(PolicyEngineError::EvaluationError(format!(
                            "CEL array length exceeds maximum allowed limit ({MAX_CEL_ARRAY_LEN})"
                        )));
                    }
                    total = total.saturating_add(24);
                    for item in arr {
                        stack.push(item);
                    }
                }
                JsonValue::Object(map) => {
                    total = total.saturating_add(48);
                    for (k, v) in map {
                        total = total.saturating_add(32).saturating_add(k.len());
                        stack.push(v);
                    }
                }
                _ => {
                    total = total.saturating_add(16);
                }
            }
            if total > max_bytes {
                return Err(PolicyEngineError::EvaluationError(format!(
                    "CEL intermediate value exceeds maximum allowed byte budget ({max_bytes} bytes)"
                )));
            }
        }
        Ok(total)
    }

    /// S03-F3: unconditional whole-AST static validation executed BEFORE
    /// `eval_and_check_ast`. Rejects unsupported AST nodes, literals, operators,
    /// and invalid arities even inside dead short-circuit branches.
    fn validate_ast_static(
        ided_expr: &cel_parser::ast::IdedExpr,
        depth: usize,
    ) -> Result<(), PolicyEngineError> {
        use cel_parser::ast::{EntryExpr, Expr};
        use cel_parser::reference::Val;

        if depth > MAX_AST_RECURSION_DEPTH {
            return Err(PolicyEngineError::EvaluationError(format!(
                "AST recursion depth exceeds evaluation budget ({MAX_AST_RECURSION_DEPTH})"
            )));
        }

        match &ided_expr.expr {
            Expr::Unspecified => Err(PolicyEngineError::EvaluationError(
                "Unspecified expression is not supported".into(),
            )),
            Expr::Struct(_) => Err(PolicyEngineError::EvaluationError(
                "Message/struct literals are not supported by the policy engine".into(),
            )),
            Expr::Ident(_) => Ok(()),
            Expr::Literal(val) => match val {
                Val::Bytes(_) => Err(PolicyEngineError::EvaluationError(
                    "Bytes literals are not supported by the policy engine".into(),
                )),
                Val::Double(d) if !d.is_finite() => Err(PolicyEngineError::EvaluationError(
                    "Non-finite float literals are not supported".into(),
                )),
                _ => Ok(()),
            },
            Expr::Select(select) => Self::validate_ast_static(&select.operand, depth + 1),
            Expr::List(list) => {
                for elem in &list.elements {
                    Self::validate_ast_static(elem, depth + 1)?;
                }
                Ok(())
            }
            Expr::Map(map) => {
                for entry in &map.entries {
                    match &entry.expr {
                        EntryExpr::MapEntry(me) => {
                            Self::validate_ast_static(&me.key, depth + 1)?;
                            Self::validate_ast_static(&me.value, depth + 1)?;
                        }
                        EntryExpr::StructField(_) => {
                            return Err(PolicyEngineError::EvaluationError(
                                "Struct field entries are not supported in map literals".into(),
                            ));
                        }
                    }
                }
                Ok(())
            }
            Expr::Comprehension(comp) => {
                Self::validate_ast_static(&comp.iter_range, depth + 1)?;
                Self::validate_ast_static(&comp.accu_init, depth + 1)?;
                Self::validate_ast_static(&comp.loop_cond, depth + 1)?;
                Self::validate_ast_static(&comp.loop_step, depth + 1)?;
                Self::validate_ast_static(&comp.result, depth + 1)
            }
            Expr::Call(call) => {
                let name = call.func_name.as_str();
                let valid_arity = match name {
                    "_[_]" | "_&&_" | "_||_" | "_==_" | "_!=_" | "_<_" | "_<=_" | "_>_"
                    | "_>=_" | "_+_" | "_-_" | "_*_" | "_/_" | "_%_" | "@in" | "check_decimals" => {
                        call.target.is_none() && call.args.len() == 2
                    }
                    "!_" | "@not_strictly_false" => call.target.is_none() && call.args.len() == 1,
                    "_?_:_" => call.target.is_none() && call.args.len() == 3,
                    "matches" | "contains" | "startsWith" | "endsWith" => {
                        (call.target.is_some() && call.args.len() == 1)
                            || (call.target.is_none() && call.args.len() == 2)
                    }
                    "size" => {
                        (call.target.is_some() && call.args.is_empty())
                            || (call.target.is_none() && call.args.len() == 1)
                    }
                    _ => {
                        return Err(PolicyEngineError::EvaluationError(format!(
                            "unknown or unsupported CEL function: '{}'",
                            name
                        )));
                    }
                };
                if !valid_arity {
                    return Err(PolicyEngineError::CompilationError(format!(
                        "Invalid argument count or target for CEL function '{}'",
                        name
                    )));
                }
                if let Some(target) = &call.target {
                    Self::validate_ast_static(target, depth + 1)?;
                }
                for arg in &call.args {
                    Self::validate_ast_static(arg, depth + 1)?;
                }
                Ok(())
            }
        }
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
            Expr::Unspecified => Err(PolicyEngineError::EvaluationError(
                "Unspecified expression is not supported".into(),
            )),
            Expr::Literal(val) => match val {
                Val::String(s) => Ok(JsonValue::String(s.clone())),
                Val::Boolean(b) => Ok(JsonValue::Bool(*b)),
                Val::Int(i) => Ok(JsonValue::Number((*i).into())),
                Val::UInt(u) => Ok(JsonValue::Number((*u).into())),
                Val::Double(d) => {
                    if let Some(n) = serde_json::Number::from_f64(*d) {
                        Ok(JsonValue::Number(n))
                    } else {
                        Err(PolicyEngineError::EvaluationError(
                            "Non-finite float literals are not supported".into(),
                        ))
                    }
                }
                Val::Bytes(_) => Err(PolicyEngineError::EvaluationError(
                    "Bytes literals are not supported by the policy engine".into(),
                )),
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
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    match lhs {
                        JsonValue::Bool(false) => Ok(JsonValue::Bool(false)),
                        JsonValue::Bool(true) => {
                            let rhs = Self::eval_and_check_ast(
                                &call.args[1],
                                env,
                                depth + 1,
                                iter_budget,
                            )?;
                            match rhs {
                                JsonValue::Bool(b) => Ok(JsonValue::Bool(b)),
                                _ => Err(PolicyEngineError::TypeMismatch(
                                    "Logical '&&' operands must evaluate to booleans".into(),
                                )),
                            }
                        }
                        _ => Err(PolicyEngineError::TypeMismatch(
                            "Logical '&&' operands must evaluate to booleans".into(),
                        )),
                    }
                } else if func_name == "_||_" {
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    match lhs {
                        JsonValue::Bool(true) => Ok(JsonValue::Bool(true)),
                        JsonValue::Bool(false) => {
                            let rhs = Self::eval_and_check_ast(
                                &call.args[1],
                                env,
                                depth + 1,
                                iter_budget,
                            )?;
                            match rhs {
                                JsonValue::Bool(b) => Ok(JsonValue::Bool(b)),
                                _ => Err(PolicyEngineError::TypeMismatch(
                                    "Logical '||' operands must evaluate to booleans".into(),
                                )),
                            }
                        }
                        _ => Err(PolicyEngineError::TypeMismatch(
                            "Logical '||' operands must evaluate to booleans".into(),
                        )),
                    }
                } else if func_name == "!_" {
                    let arg = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    match arg {
                        JsonValue::Bool(b) => Ok(JsonValue::Bool(!b)),
                        _ => Err(PolicyEngineError::TypeMismatch(
                            "Logical '!' operand must evaluate to a boolean".into(),
                        )),
                    }
                } else if func_name == "_?_:_" {
                    let cond =
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    match cond {
                        JsonValue::Bool(true) => {
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)
                        }
                        JsonValue::Bool(false) => {
                            Self::eval_and_check_ast(&call.args[2], env, depth + 1, iter_budget)
                        }
                        _ => Err(PolicyEngineError::TypeMismatch(
                            "Ternary '?:' condition must evaluate to a boolean".into(),
                        )),
                    }
                } else if func_name == "_==_" {
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    Ok(JsonValue::Bool(Self::cel_values_equal(&lhs, &rhs)))
                } else if func_name == "_!=_" {
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    Ok(JsonValue::Bool(!Self::cel_values_equal(&lhs, &rhs)))
                } else if matches!(func_name, "_<_" | "_<=_" | "_>_" | "_>=_") {
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    match (&lhs, &rhs) {
                        (JsonValue::Number(n1), JsonValue::Number(n2)) => {
                            let c1 = Self::cel_num_from_json(n1).ok_or_else(|| {
                                PolicyEngineError::TypeMismatch("Unsupported number type".into())
                            })?;
                            let c2 = Self::cel_num_from_json(n2).ok_or_else(|| {
                                PolicyEngineError::TypeMismatch("Unsupported number type".into())
                            })?;
                            let ord = Self::cel_numbers_cmp(c1, c2).ok_or_else(|| {
                                PolicyEngineError::EvaluationError(
                                    "Numeric values are not comparable".into(),
                                )
                            })?;
                            let res = match func_name {
                                "_<_" => ord == std::cmp::Ordering::Less,
                                "_<=_" => ord != std::cmp::Ordering::Greater,
                                "_>_" => ord == std::cmp::Ordering::Greater,
                                "_>=_" => ord != std::cmp::Ordering::Less,
                                _ => false,
                            };
                            Ok(JsonValue::Bool(res))
                        }
                        _ => Err(PolicyEngineError::EvaluationError(format!(
                            "Ordering comparison '{func_name}' requires numeric operands \
                             (lexicographic string ordering is not permitted), got: {lhs:?} vs {rhs:?}"
                        ))),
                    }
                } else if matches!(func_name, "_+_" | "_-_" | "_*_" | "_/_" | "_%_") {
                    let lhs = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let rhs = Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    match (&lhs, &rhs) {
                        (JsonValue::Number(n1), JsonValue::Number(n2)) => {
                            let c1 = Self::cel_num_from_json(n1).ok_or_else(|| {
                                PolicyEngineError::TypeMismatch("Unsupported number type".into())
                            })?;
                            let c2 = Self::cel_num_from_json(n2).ok_or_else(|| {
                                PolicyEngineError::TypeMismatch("Unsupported number type".into())
                            })?;
                            match (c1, c2) {
                                (CelNum::Int(i1), CelNum::Int(i2)) => {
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
                                            i1.checked_div(i2).ok_or_else(|| {
                                                PolicyEngineError::EvaluationError(
                                                    "Integer division overflow".into(),
                                                )
                                            })?
                                        }
                                        "_%_" => {
                                            if i2 == 0 {
                                                return Err(PolicyEngineError::EvaluationError(
                                                    "Modulo by zero".into(),
                                                ));
                                            }
                                            i1.checked_rem(i2).ok_or_else(|| {
                                                PolicyEngineError::EvaluationError(
                                                    "Integer modulo overflow".into(),
                                                )
                                            })?
                                        }
                                        _ => unreachable!(),
                                    };
                                    Ok(JsonValue::Number(res.into()))
                                }
                                (CelNum::UInt(u1), CelNum::UInt(u2)) => {
                                    let res = match func_name {
                                        "_+_" => u1.checked_add(u2).ok_or_else(|| {
                                            PolicyEngineError::EvaluationError(
                                                "Unsigned integer addition overflow".into(),
                                            )
                                        })?,
                                        "_-_" => u1.checked_sub(u2).ok_or_else(|| {
                                            PolicyEngineError::EvaluationError(
                                                "Unsigned integer subtraction underflow".into(),
                                            )
                                        })?,
                                        "_*_" => u1.checked_mul(u2).ok_or_else(|| {
                                            PolicyEngineError::EvaluationError(
                                                "Unsigned integer multiplication overflow".into(),
                                            )
                                        })?,
                                        "_/_" => {
                                            if u2 == 0 {
                                                return Err(PolicyEngineError::EvaluationError(
                                                    "Division by zero".into(),
                                                ));
                                            }
                                            u1 / u2
                                        }
                                        "_%_" => {
                                            if u2 == 0 {
                                                return Err(PolicyEngineError::EvaluationError(
                                                    "Modulo by zero".into(),
                                                ));
                                            }
                                            u1 % u2
                                        }
                                        _ => unreachable!(),
                                    };
                                    Ok(JsonValue::Number(res.into()))
                                }
                                (CelNum::Float(f1), CelNum::Float(f2)) => {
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
                                            return Err(PolicyEngineError::EvaluationError(
                                                "Modulo operator '%' is not supported for floats"
                                                    .into(),
                                            ));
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
                                }
                                _ => Err(PolicyEngineError::EvaluationError(format!(
                                    "Arithmetic operator '{func_name}' unsupported numeric types: {lhs:?} vs {rhs:?}"
                                ))),
                            }
                        }
                        (JsonValue::String(s1), JsonValue::String(s2)) if func_name == "_+_" => {
                            if s1.len().saturating_add(s2.len()) > MAX_CEL_STRING_BYTES {
                                return Err(PolicyEngineError::EvaluationError(format!(
                                    "CEL concatenated string exceeds maximum size ({MAX_CEL_STRING_BYTES} bytes)"
                                )));
                            }
                            Ok(JsonValue::String(format!("{}{}", s1, s2)))
                        }
                        (JsonValue::Array(a1), JsonValue::Array(a2)) if func_name == "_+_" => {
                            if a1.len().saturating_add(a2.len()) > MAX_CEL_ARRAY_LEN {
                                return Err(PolicyEngineError::EvaluationError(format!(
                                    "CEL concatenated array exceeds maximum length ({MAX_CEL_ARRAY_LEN})"
                                )));
                            }
                            let sz1 = Self::check_json_value_size(&lhs, MAX_CEL_VALUE_BYTES)?;
                            let sz2 = Self::check_json_value_size(&rhs, MAX_CEL_VALUE_BYTES)?;
                            if sz1.saturating_add(sz2) > MAX_CEL_VALUE_BYTES {
                                return Err(PolicyEngineError::EvaluationError(format!(
                                    "CEL concatenated array exceeds byte budget ({MAX_CEL_VALUE_BYTES} bytes)"
                                )));
                            }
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
                    } else {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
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
                        Err(PolicyEngineError::TypeMismatch(
                            "matches requires string arguments".into(),
                        ))
                    }
                } else if func_name == "contains" {
                    let (target, search) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let s_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, s_val)
                    } else {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let s_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, s_val)
                    };
                    match (target, search) {
                        (JsonValue::String(s), JsonValue::String(sub)) => {
                            Ok(JsonValue::Bool(s.contains(&sub)))
                        }
                        (JsonValue::String(_), _) => Ok(JsonValue::Bool(false)),
                        (JsonValue::Array(arr), elem) => Ok(JsonValue::Bool(
                            arr.iter().any(|x| Self::cel_values_equal(x, &elem)),
                        )),
                        (JsonValue::Object(map), key) => match key {
                            JsonValue::String(k) => Ok(JsonValue::Bool(map.contains_key(&k))),
                            JsonValue::Bool(_) => Ok(JsonValue::Bool(false)),
                            JsonValue::Number(n) if n.is_i64() || n.is_u64() => {
                                Ok(JsonValue::Bool(false))
                            }
                            _ => Err(PolicyEngineError::EvaluationError(
                                "Unsupported map key type in contains".into(),
                            )),
                        },
                        _ => Err(PolicyEngineError::TypeMismatch(
                            "contains target must be a string, array, or map".into(),
                        )),
                    }
                } else if func_name == "startsWith" {
                    let (target, prefix) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    } else {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    };
                    if let (JsonValue::String(s), JsonValue::String(pre)) = (target, prefix) {
                        Ok(JsonValue::Bool(s.starts_with(&pre)))
                    } else {
                        Err(PolicyEngineError::TypeMismatch(
                            "startsWith requires string arguments".into(),
                        ))
                    }
                } else if func_name == "endsWith" {
                    let (target, suffix) = if let Some(t) = &call.target {
                        let t_val = Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?;
                        let s_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        (t_val, s_val)
                    } else {
                        let t_val =
                            Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                        let p_val =
                            Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                        (t_val, p_val)
                    };
                    if let (JsonValue::String(s), JsonValue::String(suf)) = (target, suffix) {
                        Ok(JsonValue::Bool(s.ends_with(&suf)))
                    } else {
                        Err(PolicyEngineError::TypeMismatch(
                            "endsWith requires string arguments".into(),
                        ))
                    }
                } else if func_name == "@in" {
                    let item =
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    let container =
                        Self::eval_and_check_ast(&call.args[1], env, depth + 1, iter_budget)?;
                    match (item, container) {
                        (item, JsonValue::Array(arr)) => Ok(JsonValue::Bool(
                            arr.iter().any(|x| Self::cel_values_equal(x, &item)),
                        )),
                        (JsonValue::String(needle), JsonValue::String(haystack)) => {
                            Ok(JsonValue::Bool(haystack.contains(&needle)))
                        }
                        (item, JsonValue::Object(map)) => {
                            if let JsonValue::String(k) = item {
                                Ok(JsonValue::Bool(map.contains_key(&k)))
                            } else {
                                Ok(JsonValue::Bool(false))
                            }
                        }
                        _ => Err(PolicyEngineError::EvaluationError(
                            "Operator 'in' requires an array, map, or string container".into(),
                        )),
                    }
                } else if func_name == "size" {
                    let target = if let Some(t) = &call.target {
                        Self::eval_and_check_ast(t, env, depth + 1, iter_budget)?
                    } else {
                        Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?
                    };
                    let len = match target {
                        JsonValue::Array(arr) => arr.len(),
                        JsonValue::String(s) => s.len(),
                        JsonValue::Object(map) => map.len(),
                        _ => {
                            return Err(PolicyEngineError::TypeMismatch(
                                "size requires an array, string, or map".into(),
                            ));
                        }
                    };
                    let len_i64 = i64::try_from(len).map_err(|_| {
                        PolicyEngineError::EvaluationError("Container size exceeds i64".into())
                    })?;
                    Ok(JsonValue::Number(len_i64.into()))
                } else if func_name == "check_decimals" {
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
                        Ok(JsonValue::Bool(false))
                    } else {
                        Err(PolicyEngineError::TypeMismatch(
                            "check_decimals requires (string, int) arguments".into(),
                        ))
                    }
                } else if func_name == "@not_strictly_false" {
                    let val = Self::eval_and_check_ast(&call.args[0], env, depth + 1, iter_budget)?;
                    match val {
                        JsonValue::Bool(b) => Ok(JsonValue::Bool(b)),
                        _ => Ok(JsonValue::Bool(true)),
                    }
                } else {
                    return Err(PolicyEngineError::EvaluationError(format!(
                        "unknown or unsupported CEL function: '{}'",
                        func_name
                    )));
                }
            }
            Expr::List(list) => {
                if list.elements.len() > MAX_CEL_ARRAY_LEN {
                    return Err(PolicyEngineError::EvaluationError(format!(
                        "CEL list literal exceeds maximum length ({MAX_CEL_ARRAY_LEN})"
                    )));
                }
                let mut elements = Vec::with_capacity(list.elements.len());
                for elem in &list.elements {
                    elements.push(Self::eval_and_check_ast(elem, env, depth + 1, iter_budget)?);
                }
                let val = JsonValue::Array(elements);
                Self::check_json_value_size(&val, MAX_CEL_VALUE_BYTES)?;
                Ok(val)
            }
            Expr::Map(map) => {
                let mut obj = serde_json::Map::with_capacity(map.entries.len());
                for entry in &map.entries {
                    match &entry.expr {
                        EntryExpr::MapEntry(me) => {
                            let key_val =
                                Self::eval_and_check_ast(&me.key, env, depth + 1, iter_budget)?;
                            let val =
                                Self::eval_and_check_ast(&me.value, env, depth + 1, iter_budget)?;
                            if let JsonValue::String(k) = key_val {
                                obj.insert(k, val);
                            } else {
                                return Err(PolicyEngineError::EvaluationError(
                                    "Map literals require string keys".into(),
                                ));
                            }
                        }
                        EntryExpr::StructField(_) => {
                            return Err(PolicyEngineError::EvaluationError(
                                "Struct field entries are not supported in map literals".into(),
                            ));
                        }
                    }
                }
                let val = JsonValue::Object(obj);
                Self::check_json_value_size(&val, MAX_CEL_VALUE_BYTES)?;
                Ok(val)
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
                Self::check_json_value_size(&accu, MAX_CEL_VALUE_BYTES)?;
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
                    match cond {
                        JsonValue::Bool(false) => break,
                        JsonValue::Bool(true) => {}
                        _ => {
                            return Err(PolicyEngineError::TypeMismatch(
                                "CEL comprehension loop condition must evaluate to a boolean"
                                    .into(),
                            ));
                        }
                    }

                    accu = Self::eval_and_check_ast(
                        &comp.loop_step,
                        &loop_env,
                        depth + 1,
                        iter_budget,
                    )?;
                    Self::check_json_value_size(&accu, MAX_CEL_VALUE_BYTES)?;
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
                    usize::try_from(i).map_err(|_| {
                        PolicyEngineError::EvaluationError(format!("IndexOutOfBounds({i})"))
                    })
                } else if let Some(u) = n.as_u64() {
                    // Reject huge/uint indices fail-closed without 32-bit `as usize` truncation;
                    // cel-interpreter only permits signed `Int` indices for lists/strings anyway.
                    Err(PolicyEngineError::EvaluationError(format!(
                        "IndexOutOfBounds({u})"
                    )))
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

    fn cel_num_from_json(n: &serde_json::Number) -> Option<CelNum> {
        if let Some(i) = n.as_i64() {
            Some(CelNum::Int(i))
        } else if let Some(u) = n.as_u64() {
            Some(CelNum::UInt(u))
        } else {
            n.as_f64().map(CelNum::Float)
        }
    }

    fn cel_numbers_cmp(lhs: CelNum, rhs: CelNum) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;
        match (lhs, rhs) {
            (CelNum::Int(a), CelNum::Int(b)) => Some(a.cmp(&b)),
            (CelNum::UInt(a), CelNum::UInt(b)) => Some(a.cmp(&b)),
            (CelNum::Float(a), CelNum::Float(b)) => a.partial_cmp(&b),
            (CelNum::Int(a), CelNum::UInt(b)) => Some(
                u64::try_from(a)
                    .map(|x| x.cmp(&b))
                    .unwrap_or(Ordering::Less),
            ),
            (CelNum::UInt(a), CelNum::Int(b)) => Some(
                i64::try_from(a)
                    .map(|x| x.cmp(&b))
                    .unwrap_or(Ordering::Greater),
            ),
            (CelNum::Int(a), CelNum::Float(b)) => (a as f64).partial_cmp(&b),
            (CelNum::UInt(a), CelNum::Float(b)) => (a as f64).partial_cmp(&b),
            (CelNum::Float(a), CelNum::Int(b)) => a.partial_cmp(&(b as f64)),
            (CelNum::Float(a), CelNum::UInt(b)) => a.partial_cmp(&(b as f64)),
        }
    }

    fn cel_values_equal(lhs: &JsonValue, rhs: &JsonValue) -> bool {
        match (lhs, rhs) {
            (JsonValue::Null, JsonValue::Null) => true,
            (JsonValue::Bool(a), JsonValue::Bool(b)) => a == b,
            (JsonValue::String(a), JsonValue::String(b)) => a == b,
            (JsonValue::Number(n1), JsonValue::Number(n2)) => {
                match (Self::cel_num_from_json(n1), Self::cel_num_from_json(n2)) {
                    (Some(CelNum::Int(a)), Some(CelNum::Int(b))) => a == b,
                    (Some(CelNum::UInt(a)), Some(CelNum::UInt(b))) => a == b,
                    (Some(CelNum::Float(a)), Some(CelNum::Float(b))) => a == b,
                    (Some(CelNum::Int(a)), Some(CelNum::UInt(b))) => {
                        u64::try_from(a).is_ok_and(|x| x == b)
                    }
                    (Some(CelNum::UInt(a)), Some(CelNum::Int(b))) => {
                        i64::try_from(a).is_ok_and(|x| x == b)
                    }
                    (Some(CelNum::Int(a)), Some(CelNum::Float(b))) => (a as f64) == b,
                    (Some(CelNum::UInt(a)), Some(CelNum::Float(b))) => (a as f64) == b,
                    (Some(CelNum::Float(a)), Some(CelNum::Int(b))) => a == (b as f64),
                    (Some(CelNum::Float(a)), Some(CelNum::UInt(b))) => a == (b as f64),
                    _ => false,
                }
            }
            (JsonValue::Array(a), JsonValue::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Self::cel_values_equal(x, y))
            }
            (JsonValue::Object(a), JsonValue::Object(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, vx)| b.get(k).is_some_and(|vy| Self::cel_values_equal(vx, vy)))
            }
            _ => false,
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
                &voucher_json
            ),
            Ok(true)
        );

        // Test the injected custom function check_decimals
        // 50.000 has 3 decimal places
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(
                "check_decimals(Voucher.nominal_value.amount, 3)",
                &voucher_json
            ),
            Ok(true)
        );
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(
                "check_decimals(Voucher.nominal_value.amount, 2)",
                &voucher_json
            ),
            Ok(false) // Fails correctly because 3 > 2
        );

        assert!(matches!(
            DynamicPolicyEngine::evaluate_rule("Voucher.nominal_value. == 'Minuto'", &voucher_json),
            Err(PolicyEngineError::CompilationError(_))
        ));

        assert!(matches!(
            DynamicPolicyEngine::evaluate_rule("Voucher.nominal_value.amount", &voucher_json),
            Err(PolicyEngineError::TypeMismatch(_))
        ));

        assert!(matches!(
            DynamicPolicyEngine::evaluate_rule(
                "Voucher.nonexistent_field == 'Minuto'",
                &voucher_json
            ),
            Err(PolicyEngineError::EvaluationError(_))
        ));
    }
}
