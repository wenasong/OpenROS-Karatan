//! RouterOS-compatible scripting engine, `/import` runner, and event hooks.
//!
//! Supports:
//! - Variables: `:local`, `:global`, `:set`, `$var` expansion
//! - Output: `:put`
//! - Control flow: `:if (...) do={...} else={...}`, `:for i from=A to=B do={...}`,
//!   `:foreach x in=list do={...}`, `:while (...) do={...}`, `:do {...} on-error={...}`
//! - Expressions: arithmetic (`+`, `-`, `*`, `/`, `%`), string concat (`.`),
//!   comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`), logical (`&&`, `||`, `!`)
//! - Command substitution: `[find ...]` and `[/system identity get name]`
//! - Bounded execution (`MAX_STEPS = 100_000`) so scripts cannot hang the router
//! - `/import` declarative `.rsc` replay with `dry_run` mode
//! - Event hooks (`DhcpLease`, `PppUp`, `PppDown`, `NetwatchUp`, `NetwatchDown`)

use std::collections::{BTreeMap, BTreeSet};

use openros_engine::{CommandOutput, Engine};
use openros_sys::SystemBackend;

const MAX_STEPS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptVal {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<ScriptVal>),
    Nothing,
    /// RouterOS `nil`: returned by `:find` (and `:pick`) when nothing matches.
    /// Distinct from `nothing` (declared-but-unset variable): `[:typeof $x]`
    /// reports "nil" for this and "nothing" for `Nothing`.
    Nil,
}

impl ScriptVal {
    pub fn as_str(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::Int(n) => n.to_string(),
            Self::Bool(b) => if *b { "true" } else { "false" }.into(),
            Self::Array(items) => items.iter().map(Self::as_str).collect::<Vec<_>>().join(";"),
            Self::Nothing | Self::Nil => String::new(),
        }
    }

    pub fn as_i64(&self) -> Result<i64, String> {
        match self {
            Self::Int(n) => Ok(*n),
            Self::Str(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("cannot convert '{s}' to integer")),
            Self::Bool(b) => Ok(i64::from(*b)),
            _ => Err("value is not numeric".into()),
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Int(n) => *n != 0,
            Self::Str(s) => !s.is_empty() && s != "false" && s != "no" && s != "0",
            Self::Array(a) => !a.is_empty(),
            Self::Nothing | Self::Nil => false,
        }
    }
}

const MAX_EXPR_DEPTH: usize = 64;

/// Persistent + local script execution environment.
#[derive(Debug, Default)]
pub struct ScriptVm {
    pub globals: BTreeMap<String, ScriptVal>,
    pub output: Vec<String>,
    steps: usize,
    expr_depth: usize,
}

#[derive(Debug, Clone)]
pub enum HookEvent {
    DhcpLease {
        ip: String,
        mac: String,
        server: String,
        bound: bool,
    },
    PppUp {
        interface: String,
        remote_address: String,
    },
    PppDown {
        interface: String,
    },
    NetwatchUp {
        host: String,
    },
    NetwatchDown {
        host: String,
    },
}

impl ScriptVm {
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute a RouterOS script against `engine`, returning all `:put` output lines.
    pub fn eval<B: SystemBackend>(
        &mut self,
        source: &str,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<Vec<String>, String> {
        self.steps = 0;
        let mut locals = BTreeMap::new();
        self.eval_block(source, &mut locals, engine, actor)?;
        Ok(self.output.clone())
    }

    /// Run a RouterOS event hook script with pre-bound hook variables (`$leaseActIP`, etc.).
    pub fn run_hook<B: SystemBackend>(
        &mut self,
        event: &HookEvent,
        source: &str,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<Vec<String>, String> {
        self.steps = 0;
        let mut locals = BTreeMap::new();
        match event {
            HookEvent::DhcpLease {
                ip,
                mac,
                server,
                bound,
            } => {
                locals.insert("leaseActIP".into(), ScriptVal::Str(ip.clone()));
                locals.insert("leaseActMAC".into(), ScriptVal::Str(mac.clone()));
                locals.insert("leaseServerName".into(), ScriptVal::Str(server.clone()));
                locals.insert("leaseBound".into(), ScriptVal::Int(i64::from(*bound)));
            }
            HookEvent::PppUp {
                interface,
                remote_address,
            } => {
                locals.insert("interface".into(), ScriptVal::Str(interface.clone()));
                locals.insert(
                    "remoteAddress".into(),
                    ScriptVal::Str(remote_address.clone()),
                );
            }
            HookEvent::PppDown { interface } => {
                locals.insert("interface".into(), ScriptVal::Str(interface.clone()));
            }
            HookEvent::NetwatchUp { host } | HookEvent::NetwatchDown { host } => {
                locals.insert("host".into(), ScriptVal::Str(host.clone()));
            }
        }
        self.eval_block(source, &mut locals, engine, actor)?;
        Ok(self.output.clone())
    }

    fn tick(&mut self) -> Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err("script exceeded maximum execution step limit".into());
        }
        Ok(())
    }

    fn eval_block<B: SystemBackend>(
        &mut self,
        source: &str,
        locals: &mut BTreeMap<String, ScriptVal>,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<(), String> {
        for stmt in split_statements(source) {
            self.tick()?;
            let trimmed = stmt.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            self.eval_statement(trimmed, locals, engine, actor)?;
        }
        Ok(())
    }

    fn eval_statement<B: SystemBackend>(
        &mut self,
        stmt: &str,
        locals: &mut BTreeMap<String, ScriptVal>,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<(), String> {
        if let Some(rest) = stmt.strip_prefix(":local ") {
            let (name, expr) = split_first_word(rest.trim());
            let val = if expr.is_empty() {
                ScriptVal::Nothing
            } else {
                self.eval_expr(expr, locals, engine, actor)?
            };
            locals.insert(name.to_string(), val);
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":global ") {
            let (name, expr) = split_first_word(rest.trim());
            if !expr.is_empty() {
                let val = self.eval_expr(expr, locals, engine, actor)?;
                self.globals.insert(name.to_string(), val);
            } else {
                self.globals
                    .entry(name.to_string())
                    .or_insert(ScriptVal::Nothing);
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":set ") {
            let (raw_name, expr) = split_first_word(rest.trim());
            let name = raw_name.trim_start_matches('$');
            let val = self.eval_expr(expr, locals, engine, actor)?;
            if locals.contains_key(name) {
                locals.insert(name.to_string(), val);
            } else if self.globals.contains_key(name) {
                self.globals.insert(name.to_string(), val);
            } else {
                locals.insert(name.to_string(), val);
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":put ") {
            let val = self.eval_expr(rest.trim(), locals, engine, actor)?;
            self.output.push(val.as_str());
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":if ") {
            let (cond_src, after_cond) = extract_paren_group(rest.trim())?;
            let cond = self.eval_expr(cond_src, locals, engine, actor)?;
            let do_body = extract_named_block(after_cond, "do=")?;
            let else_body = extract_named_block(after_cond, "else=").ok();
            if cond.is_truthy() {
                self.eval_block(do_body, locals, engine, actor)?;
            } else if let Some(eb) = else_body {
                self.eval_block(eb, locals, engine, actor)?;
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":for ") {
            let (var, after_var) = split_first_word(rest.trim());
            let from_v = extract_kv_value(after_var, "from=")?;
            let to_v = extract_kv_value(after_var, "to=")?;
            let step_v = extract_kv_value(after_var, "step=").ok();
            let body = extract_named_block(after_var, "do=")?;
            let start = self.eval_expr(from_v, locals, engine, actor)?.as_i64()?;
            let end = self.eval_expr(to_v, locals, engine, actor)?.as_i64()?;
            // [H-12] Honor explicit step= (including negative steps); reject step=0
            let step = match step_v {
                Some(sv) => self.eval_expr(sv, locals, engine, actor)?.as_i64()?,
                None => 1,
            };
            if step == 0 {
                return Err(":for step cannot be 0".into());
            }
            let mut i = start;
            while (step > 0 && i <= end) || (step < 0 && i >= end) {
                self.tick()?;
                locals.insert(var.to_string(), ScriptVal::Int(i));
                self.eval_block(body, locals, engine, actor)?;
                match i.checked_add(step) {
                    Some(next) => i = next,
                    None => break,
                }
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":foreach ") {
            let (var, after_var) = split_first_word(rest.trim());
            let in_v = extract_kv_value(after_var, "in=")?;
            let body = extract_named_block(after_var, "do=")?;
            let list_val = self.eval_expr(in_v, locals, engine, actor)?;
            let items: Vec<ScriptVal> = match list_val {
                ScriptVal::Array(arr) => arr,
                ScriptVal::Str(s) => s
                    .split(';')
                    .filter(|p| !p.is_empty())
                    .map(|p| ScriptVal::Str(p.to_string()))
                    .collect(),
                other => vec![other],
            };
            for item in items {
                self.tick()?;
                locals.insert(var.to_string(), item);
                self.eval_block(body, locals, engine, actor)?;
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":while ") {
            let (cond_src, after_cond) = extract_paren_group(rest.trim())?;
            let body = extract_named_block(after_cond, "do=")?;
            while self.eval_expr(cond_src, locals, engine, actor)?.is_truthy() {
                self.tick()?;
                self.eval_block(body, locals, engine, actor)?;
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":do ") {
            let trimmed = rest.trim();
            let (try_body, after_try) = extract_brace_group(trimmed)?;
            let on_err = extract_named_block(after_try, "on-error=").ok();
            if let Err(err) = self.eval_block(try_body, locals, engine, actor) {
                if let Some(handler) = on_err {
                    self.eval_block(handler, locals, engine, actor)?;
                } else {
                    return Err(err);
                }
            }
            return Ok(());
        }
        if let Some(rest) = stmt.strip_prefix(":error ") {
            let msg = self.eval_expr(rest.trim(), locals, engine, actor)?;
            return Err(msg.as_str());
        }
        if let Some(rest) = stmt.strip_prefix(":log ") {
            let (level, msg_expr) = split_first_word(rest.trim());
            let (topics, msg) = match level {
                "info" | "warning" | "error" | "debug" => (
                    format!("script,{level}"),
                    self.eval_expr(msg_expr, locals, engine, actor)?.as_str(),
                ),
                _ => (
                    "script,info".to_string(),
                    self.eval_expr(rest.trim(), locals, engine, actor)?.as_str(),
                ),
            };
            engine.record_log(&topics, msg);
            return Ok(());
        }

        // Regular RouterOS command line with `$var` and `[...]` interpolation
        let expanded = self.interpolate_command(stmt, locals, engine, actor)?;
        engine.execute(&expanded, actor)?;
        Ok(())
    }

    fn lookup_var(&self, name: &str, locals: &BTreeMap<String, ScriptVal>) -> ScriptVal {
        locals
            .get(name)
            .or_else(|| self.globals.get(name))
            .cloned()
            .unwrap_or(ScriptVal::Nothing)
    }

    fn eval_expr<B: SystemBackend>(
        &mut self,
        raw: &str,
        locals: &mut BTreeMap<String, ScriptVal>,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<ScriptVal, String> {
        // OR-37: Bound expression recursion depth to prevent stack overflow from user input.
        if self.expr_depth >= MAX_EXPR_DEPTH {
            return Err("expression nesting depth limit exceeded".into());
        }
        self.expr_depth += 1;
        let res = self.eval_expr_inner(raw, locals, engine, actor);
        self.expr_depth -= 1;
        res
    }

    fn eval_expr_inner<B: SystemBackend>(
        &mut self,
        raw: &str,
        locals: &mut BTreeMap<String, ScriptVal>,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<ScriptVal, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(ScriptVal::Nothing);
        }
        // Parenthesized expression
        if s.starts_with('(') && s.ends_with(')') && matching_outer_delims(s, '(', ')') {
            return self.eval_expr(&s[1..s.len() - 1], locals, engine, actor);
        }
        // Command substitution `[ ... ]`
        if s.starts_with('[') && s.ends_with(']') && matching_outer_delims(s, '[', ']') {
            return self.eval_command_sub(&s[1..s.len() - 1], locals, engine, actor);
        }
        // Array literal `{a;b;c}`
        if s.starts_with('{') && s.ends_with('}') && matching_outer_delims(s, '{', '}') {
            let inner = &s[1..s.len() - 1];
            let mut arr = Vec::new();
            for part in inner.split(';').map(str::trim).filter(|p| !p.is_empty()) {
                arr.push(self.eval_expr(part, locals, engine, actor)?);
            }
            return Ok(ScriptVal::Array(arr));
        }

        // Binary operators by ascending precedence; `*`, `/` and `%` share one
        // level and associate left-to-right, as in RouterOS.
        for ops in [
            &["||"][..],
            &["&&"],
            &["|"],
            &["^"],
            &["&"],
            &["!="],
            &["<="],
            &[">="],
            &["="],
            &["<"],
            &[">"],
            &["<<", ">>"],
            &["."],
            &["+"],
            &["-"],
            &["*", "/", "%"],
        ] {
            if let Some((op, lhs_s, rhs_s)) = split_binary_op(s, ops) {
                let lhs = self.eval_expr(lhs_s, locals, engine, actor)?;
                let rhs = self.eval_expr(rhs_s, locals, engine, actor)?;
                return apply_binary_op(op, lhs, rhs);
            }
        }

        if let Some(rest) = s.strip_prefix('!') {
            let v = self.eval_expr(rest, locals, engine, actor)?;
            return Ok(ScriptVal::Bool(!v.is_truthy()));
        }
        if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
            let unquoted = &s[1..s.len() - 1];
            return Ok(ScriptVal::Str(self.expand_vars_in_str(unquoted, locals)));
        }
        if let Some(var_name) = s.strip_prefix('$') {
            return Ok(self.lookup_var(var_name, locals));
        }
        if s == "true" || s == "yes" {
            return Ok(ScriptVal::Bool(true));
        }
        if s == "false" || s == "no" {
            return Ok(ScriptVal::Bool(false));
        }
        if let Ok(n) = s.parse::<i64>() {
            return Ok(ScriptVal::Int(n));
        }
        Ok(ScriptVal::Str(s.to_string()))
    }

    fn eval_command_sub<B: SystemBackend>(
        &mut self,
        inner: &str,
        locals: &mut BTreeMap<String, ScriptVal>,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<ScriptVal, String> {
        let trimmed = inner.trim();
        // [H-13] Built-in RouterOS script helper functions: :len, :typeof, :pick, :find
        if let Some(arg) = trimmed.strip_prefix(":len ") {
            let v = self.eval_expr(arg.trim(), locals, engine, actor)?;
            let n = match v {
                ScriptVal::Array(a) => a.len(),
                ScriptVal::Str(s) => s.chars().count(),
                ScriptVal::Nothing | ScriptVal::Nil => 0,
                other => other.as_str().chars().count(),
            };
            return Ok(ScriptVal::Int(n as i64));
        }
        if let Some(arg) = trimmed.strip_prefix(":typeof ") {
            let v = self.eval_expr(arg.trim(), locals, engine, actor)?;
            let t = match v {
                ScriptVal::Int(_) => "num",
                ScriptVal::Bool(_) => "bool",
                ScriptVal::Str(_) => "str",
                ScriptVal::Array(_) => "array",
                ScriptVal::Nothing => "nothing",
                ScriptVal::Nil => "nil",
            };
            return Ok(ScriptVal::Str(t.to_string()));
        }
        if let Some(rest) = trimmed.strip_prefix(":pick ") {
            let toks = split_script_args(rest);
            if toks.len() < 2 {
                return Err("usage: [:pick <str|array> <start> [end]]".into());
            }
            let target = self.eval_expr(&toks[0], locals, engine, actor)?;
            let start = self
                .eval_expr(&toks[1], locals, engine, actor)?
                .as_i64()?
                .max(0) as usize;
            let end = if toks.len() >= 3 {
                Some(
                    self.eval_expr(&toks[2], locals, engine, actor)?
                        .as_i64()?
                        .max(0) as usize,
                )
            } else {
                None
            };
            return match target {
                ScriptVal::Array(arr) => {
                    let e = end.unwrap_or(start + 1).min(arr.len());
                    if toks.len() == 2 {
                        Ok(arr.get(start).cloned().unwrap_or(ScriptVal::Nothing))
                    } else if start <= e {
                        Ok(ScriptVal::Array(arr[start..e].to_vec()))
                    } else {
                        Ok(ScriptVal::Array(vec![]))
                    }
                }
                other => {
                    let chars: Vec<char> = other.as_str().chars().collect();
                    let e = end.unwrap_or(start + 1).min(chars.len());
                    if start <= e {
                        Ok(ScriptVal::Str(chars[start..e].iter().collect()))
                    } else {
                        Ok(ScriptVal::Str(String::new()))
                    }
                }
            };
        }
        if let Some(rest) = trimmed.strip_prefix(":find ") {
            // RouterOS `:find <haystack> <needle> [start]`: 0-based index of
            // the first match strictly AFTER `start` (default -1, i.e. from
            // the beginning), or `nil` when there is no match. Works on
            // strings (substring) and arrays (element equality).
            let toks = split_script_args(rest);
            if toks.len() < 2 || toks.len() > 3 {
                return Err("usage: [:find <str|array> <needle> [start]]".into());
            }
            let haystack = self.eval_expr(&toks[0], locals, engine, actor)?;
            let needle = self.eval_expr(&toks[1], locals, engine, actor)?;
            let start = if toks.len() == 3 {
                self.eval_expr(&toks[2], locals, engine, actor)?.as_i64()?
            } else {
                -1
            };
            let from = (start + 1).max(0) as usize;
            let found = match &haystack {
                ScriptVal::Array(items) => items
                    .iter()
                    .enumerate()
                    .skip(from)
                    .find(|(_, item)| **item == needle)
                    .map(|(i, _)| i),
                other => {
                    let hay: Vec<char> = other.as_str().chars().collect();
                    let ndl: Vec<char> = needle.as_str().chars().collect();
                    if ndl.is_empty() {
                        (from <= hay.len()).then_some(from)
                    } else if from + ndl.len() > hay.len() {
                        None
                    } else {
                        (from..=hay.len() - ndl.len()).find(|&i| hay[i..i + ndl.len()] == ndl[..])
                    }
                }
            };
            return Ok(match found {
                Some(i) => ScriptVal::Int(i as i64),
                None => ScriptVal::Nil,
            });
        }
        // Support `[/system identity get name]`
        if let Some((menu_part, field)) = trimmed.split_once(" get ") {
            let out = engine.execute(&format!("{} print", menu_part.trim()), actor)?;
            let field_name = field.trim();
            let val = out
                .rows
                .first()
                .and_then(|r| r.get(field_name))
                .cloned()
                .unwrap_or_default();
            return Ok(ScriptVal::Str(val));
        }
        // Support `[/ip address find interface=ether1]` or `[find comment~"rule1"]`
        if let Some((menu_part, filter_part)) = trimmed.split_once(" find") {
            let out = engine.execute(&format!("{} print", menu_part.trim()), actor)?;
            let filter = filter_part.trim();
            let filter = filter
                .strip_prefix("where")
                .map(str::trim)
                .unwrap_or(filter);
            enum Op {
                Eq,
                Ne,
                Regex,
                NotRegex,
            }
            let mut preds: Vec<(String, Op, String)> = Vec::new();
            if !filter.is_empty() {
                for tok in filter.split_whitespace() {
                    if tok == "where" {
                        continue;
                    }
                    if let Some((k, v)) = tok.split_once("!=") {
                        preds.push((k.to_string(), Op::Ne, v.trim_matches('"').to_string()));
                    } else if let Some((k, v)) = tok.split_once("!~") {
                        preds.push((k.to_string(), Op::NotRegex, v.trim_matches('"').to_string()));
                    } else if let Some((k, v)) = tok.split_once('~') {
                        if let Some(nk) = k.strip_prefix('!') {
                            preds.push((
                                nk.to_string(),
                                Op::NotRegex,
                                v.trim_matches('"').to_string(),
                            ));
                        } else {
                            preds.push((k.to_string(), Op::Regex, v.trim_matches('"').to_string()));
                        }
                    } else if let Some((k, v)) = tok.split_once('=') {
                        if let Some(nk) = k.strip_prefix('!') {
                            preds.push((nk.to_string(), Op::Ne, v.trim_matches('"').to_string()));
                        } else {
                            preds.push((k.to_string(), Op::Eq, v.trim_matches('"').to_string()));
                        }
                    } else {
                        return Err(format!(
                            "unsupported find filter '{tok}'; use key=value, key!=value, or key~pattern"
                        ));
                    }
                }
            }
            let ids: Vec<ScriptVal> = out
                .rows
                .iter()
                .filter(|r| {
                    preds.iter().all(|(k, op, v)| {
                        let actual = r.get(k).map(String::as_str).unwrap_or("");
                        match op {
                            Op::Eq => actual == v,
                            Op::Ne => actual != v,
                            Op::Regex => script_pattern_matches(actual, v),
                            Op::NotRegex => !script_pattern_matches(actual, v),
                        }
                    })
                })
                .filter_map(|r| r.get(".id").cloned().map(ScriptVal::Str))
                .collect();
            return Ok(ScriptVal::Array(ids));
        }

        let expanded = self.interpolate_command(trimmed, locals, engine, actor)?;
        let out = engine.execute(&expanded, actor)?;
        Ok(ScriptVal::Str(out.text.trim().to_string()))
    }
}

/// Split builtin arguments on whitespace, keeping quoted strings and
/// nested `[]`/`{}`/`()` groups (array literals, command substitutions)
/// intact as single tokens.
fn split_script_args(rest: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut depth = 0i32;
    for ch in rest.chars() {
        if ch == '"' {
            in_q = !in_q;
            cur.push(ch);
        } else if !in_q && matches!(ch, '[' | '{' | '(') {
            depth += 1;
            cur.push(ch);
        } else if !in_q && matches!(ch, ']' | '}' | ')') {
            depth -= 1;
            cur.push(ch);
        } else if ch.is_whitespace() && !in_q && depth <= 0 {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks
}

fn script_pattern_matches(haystack: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    pattern.split('|').any(|alt| {
        let anchored_start = alt.starts_with('^');
        let anchored_end = alt.ends_with('$');
        let inner = alt.strip_prefix('^').unwrap_or(alt);
        let inner = inner.strip_suffix('$').unwrap_or(inner);
        let parts: Vec<&str> = inner.split(".*").collect();
        if parts.len() == 1 {
            match (anchored_start, anchored_end) {
                (true, true) => haystack == inner,
                (true, false) => haystack.starts_with(inner),
                (false, true) => haystack.ends_with(inner),
                (false, false) => haystack.contains(inner),
            }
        } else {
            let mut pos = 0usize;
            for (idx, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    continue;
                }
                if idx == 0 && anchored_start {
                    if !haystack[pos..].starts_with(part) {
                        return false;
                    }
                    pos += part.len();
                } else if idx + 1 == parts.len() && anchored_end {
                    return haystack[pos..].ends_with(part);
                } else if let Some(found) = haystack[pos..].find(part) {
                    pos += found + part.len();
                } else {
                    return false;
                }
            }
            true
        }
    })
}

impl ScriptVm {
    fn expand_vars_in_str(&self, s: &str, locals: &BTreeMap<String, ScriptVal>) -> String {
        let mut out = String::new();
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '$'
                && i + 1 < chars.len()
                && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_')
            {
                i += 1;
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let name: String = chars[start..i].iter().collect();
                out.push_str(&self.lookup_var(&name, locals).as_str());
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        out
    }

    fn interpolate_command<B: SystemBackend>(
        &mut self,
        cmd: &str,
        locals: &mut BTreeMap<String, ScriptVal>,
        engine: &mut Engine<B>,
        actor: &str,
    ) -> Result<String, String> {
        let mut out = String::new();
        let bytes = cmd.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'[' {
                let mut depth = 1usize;
                let start = i + 1;
                i += 1;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'[' {
                        depth += 1;
                    } else if bytes[i] == b']' {
                        depth -= 1;
                    }
                    i += 1;
                }
                // OR-37: Check balanced `]` before slicing so unterminated `[` never panics.
                if depth != 0 || i <= start {
                    return Err("unterminated '[' in command substitution".into());
                }
                let sub = &cmd[start..i - 1];
                let val = self.eval_command_sub(sub, locals, engine, actor)?;
                out.push_str(&val.as_str());
            } else {
                let ch = cmd[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        Ok(self.expand_vars_in_str(&out, locals))
    }
}

/// Replay a declarative `.rsc` export file against `engine`.
///
/// OR-47: Atomic rollback on any line failure + multi-line quoted string support.
pub fn import_rsc<B: SystemBackend>(
    engine: &mut Engine<B>,
    source: &str,
    actor: &str,
) -> Result<usize, String> {
    // Coalesce physical lines when a double-quoted string spans multiple lines (e.g. multi-line comments).
    let mut logical_lines: Vec<(usize, String)> = Vec::new();
    let mut buf = String::new();
    let mut start_line = 1usize;
    let mut in_quote = false;
    let mut escaped = false;
    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        if !in_quote {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = line_no;
            buf.clear();
            buf.push_str(trimmed);
        } else {
            buf.push_str("\\n");
            buf.push_str(raw_line);
        }
        for ch in raw_line.chars() {
            if escaped {
                escaped = false;
            } else if ch == '\\' && in_quote {
                escaped = true;
            } else if ch == '"' {
                in_quote = !in_quote;
            }
        }
        if !in_quote {
            logical_lines.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if in_quote {
        return Err(format!(
            "import line {start_line}: unterminated double quote"
        ));
    }

    let before = engine.backend().snapshot();
    let saved_ctx = engine.context().to_vec();
    let mut applied = 0usize;
    for (line_no, line) in logical_lines {
        if let Err(e) = engine.execute(&line, actor) {
            let _ = engine.backend_mut().restore(before);
            engine.set_context(saved_ctx);
            return Err(format!("import line {line_no}: {e}"));
        }
        applied += 1;
    }
    Ok(applied)
}

/// Safe transactional `/import` wrapper supporting `dry_run` on an isolated `MockBackend` clone.
pub fn import_rsc_transactional<B: SystemBackend>(
    engine: &mut Engine<B>,
    source: &str,
    actor: &str,
    dry_run: bool,
) -> Result<usize, String> {
    import_rsc_reporting(engine, source, actor, dry_run).map(|report| report.statements)
}

/// What an import did, for the message shown to the operator.
pub struct ImportReport {
    pub statements: usize,
    /// Accounts this import left without a password, which therefore cannot log in.
    pub needs_password: Vec<String>,
}

impl ImportReport {
    /// A line naming those accounts, or nothing when there are none.
    pub fn password_note(&self) -> String {
        if self.needs_password.is_empty() {
            return String::new();
        }
        format!(
            "No password: {}. Set one (/user set <name> password=... disabled=no) before they can log in.\n",
            self.needs_password.join(", ")
        )
    }
}

fn locked_accounts<B: SystemBackend>(engine: &Engine<B>) -> BTreeSet<String> {
    engine
        .backend()
        .list_generic("user")
        .into_iter()
        // The locked-password marks of `openros_auth::is_locked_password`.
        .filter(|row| matches!(row.get("password").map(String::as_str), Some("!" | "*")))
        .filter_map(|mut row| row.remove("name"))
        .collect()
}

fn import_counting_locked<B: SystemBackend>(
    engine: &mut Engine<B>,
    source: &str,
    actor: &str,
) -> Result<ImportReport, String> {
    let before = locked_accounts(engine);
    let statements = import_rsc(engine, source, actor)?;
    let needs_password = locked_accounts(engine)
        .difference(&before)
        .cloned()
        .collect();
    Ok(ImportReport {
        statements,
        needs_password,
    })
}

/// [`import_rsc_transactional`] that also reports the accounts still waiting for a password.
pub fn import_rsc_reporting<B: SystemBackend>(
    engine: &mut Engine<B>,
    source: &str,
    actor: &str,
    dry_run: bool,
) -> Result<ImportReport, String> {
    if dry_run {
        // [H-06] Run dry-run on an isolated MockBackend snapshot so the live kernel is never touched.
        let mut mock = openros_sys::MockBackend::new();
        mock.restore(engine.backend().snapshot())?;
        let mut dry_engine = Engine::new(mock);
        return import_counting_locked(&mut dry_engine, source, actor);
    }
    import_counting_locked(engine, source, actor)
}

/// Execute a single interactive CLI line with full RouterOS scripting support:
/// - Inline scripting (`:put`, `:local`, `:global`, `:set`, `:if`, `:for`, `:foreach`, `:while`, `:do`, `:log`)
/// - `/import <file.rsc>` (loads from absolute path or engine's `/rw/files`)
/// - `/system script run <name|index>`
/// - All regular RouterOS menu commands in the given session context.
pub fn execute_cli_line<B: SystemBackend>(
    vm: &mut ScriptVm,
    engine: &mut Engine<B>,
    session_ctx: &mut Vec<String>,
    line: &str,
    actor: &str,
) -> Result<CommandOutput, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(CommandOutput::empty());
    }

    // 1. Inline RouterOS scripting statements (`:put`, `:local`, `:for`, `:if`, `:log`, etc.)
    if trimmed.starts_with(':') {
        let prev_len = vm.output.len();
        let saved_ctx = engine.context().to_vec();
        engine.set_context(session_ctx.clone());
        let res = vm.eval(trimmed, engine, actor);
        *session_ctx = engine.context().to_vec();
        engine.set_context(saved_ctx);
        let all_lines = res?;
        let new_lines = &all_lines[prev_len..];
        let text = if new_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", new_lines.join("\n"))
        };
        return Ok(CommandOutput::message(text));
    }

    // 2. `/import <file.rsc>` (or `import file-name=<file.rsc>`)
    if let Some(rest) = trimmed
        .strip_prefix("/import ")
        .or_else(|| trimmed.strip_prefix("import "))
    {
        let mut file_arg = None;
        let mut dry_run = false;
        for tok in rest.split_whitespace() {
            if tok == "dry-run=yes" || tok == "--dry-run" {
                dry_run = true;
            } else if let Some(v) = tok.strip_prefix("file-name=") {
                file_arg = Some(v.trim_matches('"').to_string());
            } else if file_arg.is_none() {
                file_arg = Some(tok.trim_matches('"').to_string());
            }
        }
        let raw_name = file_arg.ok_or("usage: /import <file.rsc> [dry-run=yes]")?;
        // OR-39: Strictly confine `/import` to `engine.files_dir()` (reject absolute paths & `..`).
        let path = openros_engine::resolve_confined_file_path(engine.files_dir(), &raw_name)?;
        let source = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let saved_ctx = engine.context().to_vec();
        engine.set_context(Vec::new());
        let report = import_rsc_reporting(engine, &source, actor, dry_run);
        engine.set_context(saved_ctx);
        let report = report?;
        return Ok(CommandOutput::message(format!(
            "{} {} lines from {raw_name}\n{}",
            if dry_run { "Validated" } else { "Imported" },
            report.statements,
            report.password_note()
        )));
    }

    // 3. `/system script run <name|index>` (works from root or from `/system/script` context)
    let normalized = trimmed.replace('/', " ");
    let parts: Vec<&str> = normalized.split_whitespace().collect();
    let script_target =
        if parts.len() >= 4 && parts[0] == "system" && parts[1] == "script" && parts[2] == "run" {
            Some(parts[3].trim_matches('"'))
        } else if session_ctx.as_slice() == ["system", "script"]
            && parts.len() >= 2
            && parts[0] == "run"
        {
            Some(parts[1].trim_matches('"'))
        } else {
            None
        };

    if let Some(target) = script_target {
        let scripts = engine.backend().list_generic("system/script");
        let found = if let Ok(idx) = target.parse::<usize>() {
            scripts.get(idx).cloned()
        } else {
            scripts.into_iter().find(|s| {
                s.get("name").map(String::as_str) == Some(target)
                    || s.get(".id").map(String::as_str) == Some(target)
            })
        };
        let Some(rec) = found else {
            return Err(format!("no such script '{target}'"));
        };
        // Netwatch, traffic monitor and nested runs all come through here.
        let actor = engine.script_run_actor(actor, rec.get("owner").map(String::as_str));
        let actor = actor.as_str();
        let source = rec.get("source").cloned().unwrap_or_default();
        let prev_len = vm.output.len();
        let saved_ctx = engine.context().to_vec();
        engine.set_context(Vec::new());
        let res = vm.eval(&source, engine, actor);
        engine.set_context(saved_ctx);
        let all_lines = res?;
        let new_lines = &all_lines[prev_len..];
        let text = if new_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", new_lines.join("\n"))
        };
        return Ok(CommandOutput::message(text));
    }

    engine.execute_in_context(session_ctx, trimmed, actor)
}

// ---- Parser helpers ----

fn split_statements(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut brace = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut in_quotes = false;
    let mut escape = false;

    for ch in src.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            cur.push(ch);
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                cur.push(ch);
            }
            '{' => {
                brace += 1;
                cur.push(ch);
            }
            '}' => {
                brace = brace.saturating_sub(1);
                cur.push(ch);
            }
            '(' => {
                paren += 1;
                cur.push(ch);
            }
            ')' => {
                paren = paren.saturating_sub(1);
                cur.push(ch);
            }
            '[' => {
                bracket += 1;
                cur.push(ch);
            }
            ']' => {
                bracket = bracket.saturating_sub(1);
                cur.push(ch);
            }
            ';' | '\n' if brace == 0 && paren == 0 && bracket == 0 => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

fn split_first_word(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn matching_outer_delims(s: &str, open: char, close: char) -> bool {
    let mut depth = 0usize;
    let mut in_quotes = false;
    for (idx, ch) in s.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        }
        if in_quotes {
            continue;
        }
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 && idx + ch.len_utf8() < s.len() {
                return false;
            }
        }
    }
    depth == 0
}

fn extract_paren_group(s: &str) -> Result<(&str, &str), String> {
    if !s.starts_with('(') {
        return Err(format!("expected '(' in '{s}'"));
    }
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                return Ok((&s[1..i], s[i + 1..].trim_start()));
            }
        }
    }
    Err("unterminated '('".into())
}

fn extract_brace_group(s: &str) -> Result<(&str, &str), String> {
    if !s.starts_with('{') {
        return Err(format!("expected '{{' in '{s}'"));
    }
    let mut depth = 0usize;
    let mut in_quotes = false;
    for (i, ch) in s.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        }
        if in_quotes {
            continue;
        }
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return Ok((&s[1..i], s[i + 1..].trim_start()));
            }
        }
    }
    Err("unterminated '{'".into())
}

fn extract_named_block<'a>(s: &'a str, key: &str) -> Result<&'a str, String> {
    let pos = s
        .find(key)
        .ok_or_else(|| format!("missing '{key}{{...}}' block"))?;
    let after = s[pos + key.len()..].trim_start();
    let (body, _) = extract_brace_group(after)?;
    Ok(body)
}

fn extract_kv_value<'a>(s: &'a str, key: &str) -> Result<&'a str, String> {
    let pos = s
        .find(key)
        .ok_or_else(|| format!("missing parameter '{key}'"))?;
    let after = &s[pos + key.len()..];
    if after.starts_with('{') {
        let (body, _) = extract_brace_group(after)?;
        return Ok(&after[..body.len() + 2]);
    }
    if after.starts_with('[') {
        let mut depth = 0usize;
        for (i, ch) in after.char_indices() {
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth -= 1;
                if depth == 0 {
                    return Ok(&after[..=i]);
                }
            }
        }
    }
    let end = after.find(char::is_whitespace).unwrap_or(after.len());
    Ok(&after[..end])
}

/// True when the `+`/`-` at `idx` is glued between two bare-word characters, as in
/// `wb-script-ran` or `my-list`. RouterOS treats such a token as a plain string, so it must not
/// be split as arithmetic. Digits on both sides stay arithmetic (`10-4`); a letter next to a
/// number counts as a bare word (`a-1`, `1-a`) because RouterOS identifiers may end in a digit.
/// Spacing always wins: `$a - $b` and `10 - 4` keep their operator because the neighbours are
/// whitespace, and a `$`-prefixed token is a variable rather than a bare word.
fn is_bare_word_sign(bytes: &[u8], idx: usize) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let Some(&prev) = bytes.get(idx.wrapping_sub(1)) else {
        return false;
    };
    let Some(&next) = bytes.get(idx + 1) else {
        return false;
    };
    if !is_word(prev) || !is_word(next) {
        return false;
    }
    // Both sides numeric -> real arithmetic (`10-4`, `7-3`).
    if prev.is_ascii_digit() && next.is_ascii_digit() {
        return false;
    }
    // Walk back over the word: a `$` prefix means a variable, so keep the operator.
    let start = bytes[..idx]
        .iter()
        .rposition(|&b| !is_word(b))
        .map_or(0, |p| p + 1);
    bytes.get(start.wrapping_sub(1)) != Some(&b'$')
}

fn split_binary_op<'a>(s: &'a str, ops: &[&'a str]) -> Option<(&'a str, &'a str, &'a str)> {
    let bytes = s.as_bytes();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut in_quotes = false;

    // [H-12] Split on the RIGHTMOST top-level operator so `-`, `/`, `%`, etc. are left-associative
    // (e.g. `10-4-3` -> `(10-4)-3 = 3`, `100/5/2` -> `(100/5)/2 = 10`). Operators in
    // `ops` share one precedence level, so `2*3/2` splits at `/` -> `(2*3)/2 = 3`.
    let mut best: Option<(usize, &'a str)> = None;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' => in_quotes = !in_quotes,
            b'(' if !in_quotes => paren += 1,
            b')' if !in_quotes => paren = paren.saturating_sub(1),
            b'[' if !in_quotes => bracket += 1,
            b']' if !in_quotes => bracket = bracket.saturating_sub(1),
            b'{' if !in_quotes => brace += 1,
            b'}' if !in_quotes => brace = brace.saturating_sub(1),
            _ => {}
        }
        let Some(&op) = ops.iter().find(|op| bytes[i..].starts_with(op.as_bytes())) else {
            continue;
        };
        if !in_quotes && paren == 0 && bracket == 0 && brace == 0 && i > 0 {
            // Avoid splitting `!=`, `<=`, `>=` when searching for `=`, `<`, `>`
            if op == "="
                && (bytes[i - 1] == b'!'
                    || bytes[i - 1] == b'<'
                    || bytes[i - 1] == b'>'
                    || bytes.get(i + 1) == Some(&b'='))
            {
                continue;
            }
            if (op == "<" || op == ">")
                && (bytes.get(i + 1) == Some(&b'=')
                    || bytes[i - 1] == bytes[i]
                    || bytes.get(i + 1) == Some(&bytes[i]))
            {
                continue;
            }
            // Avoid splitting `&&`/`||` when searching for bitwise `&`/`|`
            if (op == "&" || op == "|")
                && (bytes[i - 1] == bytes[i] || bytes.get(i + 1) == Some(&bytes[i]))
            {
                continue;
            }
            // Only treat `.` as string concat when surrounded by spaces or quotes/vars
            if op == "."
                && bytes[i - 1].is_ascii_digit()
                && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
            {
                continue;
            }
            // A `+`/`-` right after another operator is unary (`6/-2`, `2*-3`)
            if (op == "+" || op == "-")
                && s[..i]
                    .trim_end()
                    .bytes()
                    .next_back()
                    .is_some_and(|b| b"*/%+-=<>!&|(".contains(&b))
            {
                continue;
            }
            // A glued `+`/`-` inside an unquoted bare word is part of the word,
            // not arithmetic (`wb-script-ran`, `my-list`).
            if (op == "+" || op == "-") && is_bare_word_sign(bytes, i) {
                continue;
            }
            best = Some((i, op));
        }
    }
    best.map(|(i, op)| (op, s[..i].trim(), s[i + op.len()..].trim()))
}

fn apply_binary_op(op: &str, lhs: ScriptVal, rhs: ScriptVal) -> Result<ScriptVal, String> {
    match op {
        "+" => Ok(ScriptVal::Int(lhs.as_i64()? + rhs.as_i64()?)),
        "-" => Ok(ScriptVal::Int(lhs.as_i64()? - rhs.as_i64()?)),
        "*" => Ok(ScriptVal::Int(lhs.as_i64()? * rhs.as_i64()?)),
        "/" => {
            let d = rhs.as_i64()?;
            if d == 0 {
                return Err("division by zero".into());
            }
            Ok(ScriptVal::Int(lhs.as_i64()? / d))
        }
        "%" => {
            let d = rhs.as_i64()?;
            if d == 0 {
                return Err("modulo by zero".into());
            }
            Ok(ScriptVal::Int(lhs.as_i64()? % d))
        }
        "." => Ok(ScriptVal::Str(format!("{}{}", lhs.as_str(), rhs.as_str()))),
        "=" => Ok(ScriptVal::Bool(lhs.as_str() == rhs.as_str())),
        "!=" => Ok(ScriptVal::Bool(lhs.as_str() != rhs.as_str())),
        "<" => Ok(ScriptVal::Bool(lhs.as_i64()? < rhs.as_i64()?)),
        "<=" => Ok(ScriptVal::Bool(lhs.as_i64()? <= rhs.as_i64()?)),
        ">" => Ok(ScriptVal::Bool(lhs.as_i64()? > rhs.as_i64()?)),
        ">=" => Ok(ScriptVal::Bool(lhs.as_i64()? >= rhs.as_i64()?)),
        "&" => Ok(ScriptVal::Int(lhs.as_i64()? & rhs.as_i64()?)),
        "|" => Ok(ScriptVal::Int(lhs.as_i64()? | rhs.as_i64()?)),
        "^" => Ok(ScriptVal::Int(lhs.as_i64()? ^ rhs.as_i64()?)),
        "<<" | ">>" => {
            let shift =
                u32::try_from(rhs.as_i64()?).map_err(|_| "shift count out of range".to_string())?;
            let value = lhs.as_i64()?;
            let shifted = if op == "<<" {
                value.checked_shl(shift)
            } else {
                value.checked_shr(shift)
            };
            shifted
                .map(ScriptVal::Int)
                .ok_or_else(|| "shift count out of range".to_string())
        }
        "&&" => Ok(ScriptVal::Bool(lhs.is_truthy() && rhs.is_truthy())),
        "||" => Ok(ScriptVal::Bool(lhs.is_truthy() || rhs.is_truthy())),
        _ => Err(format!("unsupported operator '{op}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::MockBackend;

    #[test]
    fn evaluates_loops_conditionals_on_error_and_command_substitution() {
        let mut engine = Engine::new(MockBackend::new());
        engine
            .execute("/system identity set name=core-rtr", "admin")
            .unwrap();
        engine
            .execute(
                "/ip address add interface=ether1 address=192.168.88.1/24",
                "admin",
            )
            .unwrap();

        let mut vm = ScriptVm::new();
        let script = r#"
            :local total 0
            :for i from=1 to=4 do={ :set total ($total + $i) }
            :put $total
            :put [/system identity get name]
            :local ids [/ip address find interface=ether1]
            :foreach id in=$ids do={ :put ("found=" . $id) }
            :do { :error "boom" } on-error={ :put "recovered" }
        "#;
        let out = vm.eval(script, &mut engine, "admin").unwrap();
        assert_eq!(out, vec!["10", "core-rtr", "found=*1", "recovered"]);
    }

    #[test]
    fn runs_dhcp_lease_hook_and_export_import_roundtrip() {
        let mut engine1 = Engine::new(MockBackend::new());
        engine1
            .execute("/system identity set name=exported-gw", "admin")
            .unwrap();
        engine1
            .execute(
                "/ip address add interface=ether1 address=10.20.0.1/24",
                "admin",
            )
            .unwrap();
        let exported = engine1.export_all();

        let mut engine2 = Engine::new(MockBackend::new());
        // Dry-run must validate without mutating engine2
        let count = import_rsc_transactional(&mut engine2, &exported, "admin", true).unwrap();
        assert!(count >= 2);
        assert_eq!(engine2.identity(), "OpenROS-Rust");
        assert!(engine2.backend().list_addresses().is_empty());

        // Real import produces identical state
        import_rsc_transactional(&mut engine2, &exported, "admin", false).unwrap();
        assert_eq!(engine2.identity(), "exported-gw");
        assert_eq!(engine2.backend().list_addresses().len(), 1);

        // DHCP lease hook
        let mut vm = ScriptVm::new();
        let hook_out = vm
            .run_hook(
                &HookEvent::DhcpLease {
                    ip: "10.20.0.50".into(),
                    mac: "02:00:00:00:00:50".into(),
                    server: "lan".into(),
                    bound: true,
                },
                ":if ($leaseBound = 1) do={ :put (\"lease:\" . $leaseActIP) }",
                &mut engine2,
                "admin",
            )
            .unwrap();
        assert_eq!(hook_out, vec!["lease:10.20.0.50"]);
    }

    #[test]
    fn interactive_cli_executes_inline_scripts_log_and_stored_scripts() {
        let mut engine = Engine::new(MockBackend::new());
        let mut vm = ScriptVm::new();
        let mut ctx = Vec::new();

        let out =
            execute_cli_line(&mut vm, &mut engine, &mut ctx, ":put (2 + 3 * 4)", "admin").unwrap();
        assert_eq!(out.text.trim(), "14");

        execute_cli_line(
            &mut vm,
            &mut engine,
            &mut ctx,
            ":log info \"hello-log\"",
            "admin",
        )
        .unwrap();
        let log_out =
            execute_cli_line(&mut vm, &mut engine, &mut ctx, "/log print", "admin").unwrap();
        assert!(log_out.text.contains("hello-log"));

        execute_cli_line(
            &mut vm,
            &mut engine,
            &mut ctx,
            "/system script add name=greet source=\":put (\\\"hi-\\\" . [/system identity get name])\"",
            "admin",
        )
        .unwrap();
        let run_out = execute_cli_line(
            &mut vm,
            &mut engine,
            &mut ctx,
            "/system script run greet",
            "admin",
        )
        .unwrap();
        assert_eq!(run_out.text.trim(), "hi-OpenROS-Rust");
    }

    #[test]
    fn left_associative_arith_and_negative_for_step() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        let mut vm = ScriptVm::new();
        let out = vm
            .eval(
                ":put (10-4-3); :put (100/5/2); :for i from=3 to=1 step=-1 do={ :put $i }",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(out, vec!["3", "10", "3", "2", "1"]);
    }

    #[test]
    fn hyphenated_bare_words_stay_strings_and_arithmetic_still_works() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        let mut vm = ScriptVm::new();

        // Bare words glued by `-`/`+` are plain strings, not subtraction.
        let out = vm
            .eval(
                ":put wb-script-ran; :put a-b; :put my-list; :put add-src-to-address-list; \
                 :put a-1; :put 1-a; :put a+b",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(
            out,
            vec![
                "wb-script-ran",
                "a-b",
                "my-list",
                "add-src-to-address-list",
                "a-1",
                "1-a",
                "a+b",
            ]
        );

        // Numbers and variables keep arithmetic, spaced or glued.
        let mut vm = ScriptVm::new();
        let out = vm
            .eval(
                ":global x 10; :global y 4; :put ($x-$y); :put ($x - $y); \
                 :put (10-4); :put (10 - 4); :put (7+3); :put wb-script-ran",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(out, vec!["6", "6", "6", "6", "10", "wb-script-ran"]);

        // A stored script with a hyphenated message runs and reaches the log (BUG-01).
        let mut vm = ScriptVm::new();
        let mut ctx = Vec::new();
        execute_cli_line(
            &mut vm,
            &mut engine,
            &mut ctx,
            "/system script add name=demo source=\":log info wb-script-ran\"",
            "admin",
        )
        .unwrap();
        execute_cli_line(
            &mut vm,
            &mut engine,
            &mut ctx,
            "/system script run demo",
            "admin",
        )
        .unwrap();
        let log_out =
            execute_cli_line(&mut vm, &mut engine, &mut ctx, "/log print", "admin").unwrap();
        assert!(
            log_out.text.contains("wb-script-ran"),
            "hyphenated :log message should reach the log: {}",
            log_out.text
        );
    }

    #[test]
    fn mixed_multiplicative_operators_are_left_associative() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        let mut vm = ScriptVm::new();
        let out = vm
            .eval(
                ":put (2*3/2); :put (2*3%2); :put (100/5*2); :put (2%3*4); \
                 :put (3*4/2%5); :put (2+3*4); :put ((2+3)*4); :put (7/2); \
                 :put (7%3); :put (-2*3); :put (6/-2)",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(
            out,
            vec!["3", "0", "40", "8", "1", "14", "20", "3", "1", "-6", "-3"]
        );
    }

    #[test]
    fn bitwise_operators_evaluate_as_integers() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        let mut vm = ScriptVm::new();
        let out = vm
            .eval(
                ":put (5 & 3); :put (5 | 3); :put (5 ^ 3); :put (1 << 4); \
                 :put (256 >> 4); :put (1 + 2 << 3); :put (2 * 3 & 6); \
                 :put (1 | 2 & 3); :put (-8 >> 2); :put ((5 & 3) = 1); \
                 :put (true && true); :put (false || true)",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(
            out,
            vec![
                "1", "7", "6", "16", "16", "24", "6", "3", "-2", "true", "true", "true"
            ]
        );
        assert!(vm.eval(":put (1 << 64)", &mut engine, "admin").is_err());
        assert!(vm.eval(":put (1 << -1)", &mut engine, "admin").is_err());
    }

    #[test]
    fn script_builtins_len_typeof_pick() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        let mut vm = ScriptVm::new();
        let out = vm
            .eval(
                ":put [:len \"hello\"]; :put [:typeof 42]; :put [:pick \"abcdef\" 1 4]",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(out, vec!["5", "num", "bcd"]);
    }
    #[test]
    fn script_builtin_find_string_and_array() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        let mut vm = ScriptVm::new();
        let out = vm
            .eval(
                ":put [:find \"abcdef\" \"cd\"]; \
                 :put [:typeof [:find \"abcdef\" \"zz\"]]; \
                 :put [:find \"abcabc\" \"bc\" 2]; \
                 :put [:find \"abcabc\" \"bc\" 1]; \
                 :put [:find \"abc\" \"\"]; \
                 :put [:typeof [:find \"abc\" \"a\" 5]]; \
                 :put [:find {1;2;3} 2]; \
                 :put [:typeof [:find {1;2;3} 9]]; \
                 :local s \"hello world\"; :put [:find $s \"world\"]; \
                 :put [:typeof [:find $s \"mars\"]]",
                &mut engine,
                "admin",
            )
            .unwrap();
        assert_eq!(
            out,
            vec!["2", "nil", "4", "4", "0", "nil", "1", "nil", "6", "nil"]
        );
        // Wrong argument count is a usage error, like :pick.
        let err = vm
            .eval(":put [:find \"abc\"]", &mut engine, "admin")
            .unwrap_err();
        assert!(err.contains("usage: [:find"), "{err}");
    }

    #[test]
    fn or47_import_handles_multiline_comments_and_rolls_back_atomically() {
        let mut engine = Engine::new(openros_sys::MockBackend::default());
        // 1. Multi-line double-quoted comment in .rsc imports cleanly
        let rsc_ok =
            "/ip firewall address-list\nadd list=mgmt address=10.0.0.1 comment=\"line1\nline2\"\n";
        let n = import_rsc(&mut engine, rsc_ok, "admin").unwrap();
        assert_eq!(n, 2);
        let list = engine.backend().list_address_lists();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].address, "10.0.0.1");

        // 2. Error mid-file rolls back earlier lines atomically
        let rsc_bad = "/system identity set name=partial-bad\n/ip firewall filter add chain=input action=drop place-before=bogus\n";
        assert!(import_rsc(&mut engine, rsc_bad, "admin").is_err());
        assert_ne!(engine.identity(), "partial-bad");
        assert!(engine.backend().list_firewall_rules("filter").is_empty());
    }

    #[test]
    fn script_run_uses_no_more_rights_than_its_last_editor() {
        let mut engine = Engine::new(openros_sys::MockBackend::new());
        engine
            .execute(
                "/user add name=noc group=write password=Noc-pass-1",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/system script add name=job source=\":log info a\"",
                "admin",
            )
            .unwrap();
        engine
            .execute(
                "/system script set job source=\"/user add name=extra group=full password=Extra-pass-1\"",
                "noc",
            )
            .unwrap();
        let mut vm = ScriptVm::new();
        let mut ctx = Vec::new();
        let run = execute_cli_line(
            &mut vm,
            &mut engine,
            &mut ctx,
            "/system script run job",
            "admin",
        );
        assert!(run.is_err());
        assert!(
            !engine
                .backend()
                .list_generic("user")
                .iter()
                .any(|u| u.get("name").map(String::as_str) == Some("extra"))
        );
    }

    #[test]
    fn import_names_the_accounts_that_need_a_password() {
        let mut engine = Engine::new(openros_sys::MockBackend::new());
        // Already locked before the import, so not something this import left behind.
        engine
            .execute("/user add name=keyonly group=read", "admin")
            .unwrap();
        let source = "/user add name=alice group=write disabled=yes\n\
                      /user add name=bob group=read disabled=yes\n\
                      /user add name=carol group=read password=Carol-pass-1\n";

        let preview = import_rsc_reporting(&mut engine, source, "admin", true).unwrap();
        assert_eq!(preview.needs_password, ["alice", "bob"]);

        let report = import_rsc_reporting(&mut engine, source, "admin", false).unwrap();
        assert_eq!(report.needs_password, ["alice", "bob"]);
        let note = report.password_note();
        assert!(note.starts_with("No password: alice, bob."), "{note}");
        assert!(!note.contains("Carol-pass-1"));
    }

    #[test]
    fn imported_container_env_values_stay_out_of_the_log() {
        let dir = std::env::temp_dir().join(format!("openros-env-import-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("envs.rsc"),
            "/container envs\nadd name=a key=A value=ImportSecret!1\n",
        )
        .unwrap();
        let mut engine = Engine::new(MockBackend::new());
        engine.set_files_dir(dir.clone());
        let mut vm = ScriptVm::new();
        let mut ctx = Vec::new();
        execute_cli_line(&mut vm, &mut engine, &mut ctx, "/import envs.rsc", "admin").unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(engine.backend().list_generic("container/envs").len(), 1);
        let log = engine.execute("/log print", "admin").unwrap().text;
        assert!(log.contains("name=a"), "{log}");
        assert!(!log.contains("ImportSecret!1"), "{log}");
    }
}
