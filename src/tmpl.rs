//! A small text/template engine covering exactly the constructs used by the
//! bundled HTML templates (Go `html/template` subset):
//!
//! - `{{ .Field }}` variable output (HTML-escaped);
//! - `{{ if .Field }} ... {{ else }} ... {{ end }}` truthiness conditionals;
//! - `{{ if not .Field }}` and `{{ if or .A .B }}` expressions;
//! - `{{ template "name" . }}` sub-template inclusion;
//! - `{{-` / `-}}` whitespace trim markers.
//!
//! Truthiness mirrors Go: strings are false when empty, numbers when zero,
//! booleans as-is.

use std::collections::HashMap;

/// A field value that can be rendered.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Uint(u64),
    Decimal(u128),
    F64(f64),
    Bool(bool),
}

impl Value {
    pub fn truthy(&self) -> bool {
        match self {
            Value::Str(s) => !s.is_empty(),
            Value::Uint(u) => *u != 0,
            Value::Decimal(d) => *d != 0,
            Value::F64(f) => *f != 0.0 && !f.is_nan(),
            Value::Bool(b) => *b,
        }
    }

    pub fn render(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Uint(u) => u.to_string(),
            Value::Decimal(d) => d.to_string(),
            Value::F64(f) => f.to_string(),
            Value::Bool(b) => b.to_string(),
        }
    }
}

/// The data passed to templates must be able to answer `.Field` lookups.
pub trait Data {
    fn lookup(&self, field: &str) -> Option<Value>;
}

#[derive(Debug)]
enum Node {
    Text(String),
    Var(String),
    If {
        cond: Cond,
        then: Vec<Node>,
        alt: Vec<Node>,
    },
    Tmpl(String),
}

#[derive(Debug)]
enum Cond {
    Truthy(String),
    Not(String),
    Or(String, String),
}

enum Stop {
    None,
    Else,
    End,
}

pub struct TemplateSet {
    templates: HashMap<String, Vec<Node>>,
}

impl TemplateSet {
    /// Parse a set of named templates. Each name maps to a full template
    /// source (the bundled files are keyed by file name, matching Go's
    /// `template.ParseGlob`).
    pub fn parse(
        files: &HashMap<String, String>,
    ) -> Result<TemplateSet, String> {
        let mut templates = HashMap::new();
        for (name, src) in files {
            let mut p = Parser {
                src: src.as_str(),
                pos: 0,
                trim_next: false,
            };
            let (nodes, stop) = p.parse_nodes(false)?;
            match stop {
                Stop::None => {}
                _ => return Err(format!("{name}: unexpected 'end'/'else'")),
            }
            templates.insert(name.clone(), nodes);
        }
        Ok(TemplateSet { templates })
    }

    /// Render the template `name` with `data`.
    pub fn render(&self, name: &str, data: &dyn Data, out: &mut String) -> Result<(), String> {
        let nodes = self
            .templates
            .get(name)
            .ok_or_else(|| format!("template {name:?} not found"))?;
        render_nodes(nodes, data, self, out)
    }
}

fn render_nodes(
    nodes: &[Node],
    data: &dyn Data,
    set: &TemplateSet,
    out: &mut String,
) -> Result<(), String> {
    for node in nodes {
        match node {
            Node::Text(t) => out.push_str(t),
            Node::Var(f) => match data.lookup(f) {
                Some(v) => out.push_str(&escape_html(&v.render())),
                None => return Err(format!("unknown field {f:?}")),
            },
            Node::If { cond, then, alt } => {
                let ok = match cond {
                    Cond::Truthy(f) => data.lookup(f).map(|v| v.truthy()).unwrap_or(false),
                    Cond::Not(f) => data.lookup(f).map(|v| !v.truthy()).unwrap_or(true),
                    Cond::Or(a, b) => data
                        .lookup(a)
                        .map(|v| v.truthy())
                        .unwrap_or(false)
                        || data.lookup(b).map(|v| v.truthy()).unwrap_or(false),
                };
                render_nodes(if ok { then } else { alt }, data, set, out)?;
            }
            Node::Tmpl(name) => set.render(name, data, out)?,
        }
    }
    Ok(())
}

/// HTML-escape a rendered value (Go `html/template` escapes &, <, >, " and
/// ').
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    trim_next: bool,
}

impl<'a> Parser<'a> {
    /// Parse nodes until EOF (`until_end == false`) or an `end`/`else`
    /// token. Returns the nodes and what stopped the parse.
    fn parse_nodes(&mut self, until_end: bool) -> Result<(Vec<Node>, Stop), String> {
        let mut nodes = Vec::new();
        loop {
            let start = self.src[self.pos..].find("{{");
            match start {
                None => {
                    let text = self.text_with_trim();
                    if !text.is_empty() {
                        nodes.push(Node::Text(text));
                    }
                    return Ok((nodes, Stop::None));
                }
                Some(off) => {
                    let open = self.pos + off;
                    let text = &self.src[self.pos..open];
                    let text = if self.trim_next {
                        text.trim_start().to_string()
                    } else {
                        text.to_string()
                    };
                    self.trim_next = false;
                    if !text.is_empty() {
                        nodes.push(Node::Text(text));
                    }
                    self.pos = open + 2;

                    let close = self.src[self.pos..].find("}}");
                    let close = close.ok_or("unterminated template action")?;
                    let raw = &self.src[self.pos..self.pos + close];
                    self.pos += close + 2;

                    let mut inner = raw;
                    let trim_before = inner.starts_with('-');
                    if trim_before {
                        inner = inner[1..].trim_start();
                        // trim trailing whitespace of the last text node
                        if let Some(Node::Text(t)) = nodes.last_mut() {
                            *t = t.trim_end().to_string();
                        }
                        if nodes.last().is_some_and(|n| matches!(n, Node::Text(t) if t.is_empty())) {
                            nodes.pop();
                        }
                    }
                    let trim_after = inner.ends_with('-');
                    if trim_after {
                        inner = inner[..inner.len() - 1].trim_end();
                    }
                    self.trim_next = trim_after;

                    let body = inner.trim();
                    if let Some(rest) = body.strip_prefix("if ") {
                        let cond = parse_cond(rest)?;
                        let (then, stop) = self.parse_nodes(true)?;
                        let alt = match stop {
                            Stop::Else => {
                                let (alt, stop2) = self.parse_nodes(true)?;
                                match stop2 {
                                    Stop::End => alt,
                                    _ => {
                                        return Err(
                                            "unterminated 'if' (missing 'end')".into()
                                        )
                                    }
                                }
                            }
                            Stop::End => Vec::new(),
                            Stop::None => {
                                return Err("unterminated 'if' (missing 'end')".into())
                            }
                        };
                        nodes.push(Node::If { cond, then, alt });
                    } else if body == "else" {
                        if !until_end {
                            return Err("unexpected 'else'".into());
                        }
                        return Ok((nodes, Stop::Else));
                    } else if body == "end" {
                        if !until_end {
                            return Err("unexpected 'end'".into());
                        }
                        return Ok((nodes, Stop::End));
                    } else if let Some(rest) = body.strip_prefix("template ") {
                        // `template "name" .` (or a field arg, which we
                        // ignore — the data context is always the root).
                        let name = rest
                            .split_once('"')
                            .and_then(|(_, r)| r.split_once('"').map(|(n, _)| n))
                            .ok_or_else(|| "malformed template action".to_string())?;
                        nodes.push(Node::Tmpl(name.to_string()));
                    } else if let Some(field) = body.strip_prefix('.') {
                        nodes.push(Node::Var(field.to_string()));
                    } else {
                        return Err(format!("unsupported template action: {raw:?}"));
                    }
                }
            }
        }
    }

    fn text_with_trim(&mut self) -> String {
        let t = &self.src[self.pos..];
        self.pos = self.src.len();
        if self.trim_next {
            self.trim_next = false;
            t.trim_start().to_string()
        } else {
            t.to_string()
        }
    }
}

fn parse_cond(expr: &str) -> Result<Cond, String> {
    let tokens: Vec<&str> = expr.split_whitespace().collect();
    match tokens.first().copied() {
        Some("not") if tokens.len() == 2 => {
            let f = tokens[1].strip_prefix('.').ok_or("bad 'not' operand")?;
            Ok(Cond::Not(f.to_string()))
        }
        Some("or") if tokens.len() == 3 => {
            let a = tokens[1].strip_prefix('.').ok_or("bad 'or' operand")?;
            let b = tokens[2].strip_prefix('.').ok_or("bad 'or' operand")?;
            Ok(Cond::Or(a.to_string(), b.to_string()))
        }
        _ => {
            let f = expr.strip_prefix('.').ok_or("bad 'if' expression")?;
            if f.contains(' ') {
                return Err("unsupported 'if' expression".into());
            }
            Ok(Cond::Truthy(f.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct D(&'static str, i64, bool, Option<f64>);
    impl Data for D {
        fn lookup(&self, field: &str) -> Option<Value> {
            match field {
                "S" => Some(Value::Str(self.0.to_string())),
                "N" => Some(Value::Uint(self.1 as u64)),
                "B" => Some(Value::Bool(self.2)),
                "F" => self.3.map(Value::F64),
                _ => None,
            }
        }
    }

    fn render_one(src: &str, data: &D) -> String {
        let mut files = HashMap::new();
        files.insert("t".to_string(), src.to_string());
        let set = TemplateSet::parse(&files).unwrap();
        let mut out = String::new();
        set.render("t", data, &mut out).unwrap();
        out
    }

    #[test]
    fn var_and_escape() {
        assert_eq!(render_one("a {{ .S }} b", &D("x&y", 0, false, None)), "a x&amp;y b");
    }

    #[test]
    fn if_truthy_and_else() {
        assert_eq!(render_one("{{ if .S }}yes{{ else }}no{{ end }}", &D("hi", 0, false, None)), "yes");
        assert_eq!(render_one("{{ if .S }}yes{{ else }}no{{ end }}", &D("", 0, false, None)), "no");
        assert_eq!(render_one("{{ if .N }}yes{{ else }}no{{ end }}", &D("", 7, false, None)), "yes");
        assert_eq!(render_one("{{ if .N }}yes{{ else }}no{{ end }}", &D("", 0, false, None)), "no");
    }

    #[test]
    fn if_not_and_or() {
        assert_eq!(render_one("{{ if not .B }}off{{ end }}", &D("", 0, false, None)), "off");
        assert_eq!(render_one("{{ if not .B }}off{{ end }}", &D("", 0, true, None)), "");
        assert_eq!(render_one("{{ if or .S .N }}both{{ end }}", &D("", 0, false, None)), "");
        assert_eq!(render_one("{{ if or .S .N }}both{{ end }}", &D("", 5, false, None)), "both");
        assert_eq!(render_one("{{ if or .S .N }}both{{ end }}", &D("x", 0, false, None)), "both");
        assert_eq!(render_one("{{ if or .S .N }}both{{ end }}", &D("", 0, false, None)), "");
    }

    #[test]
    fn nested_ifs() {
        assert_eq!(
            render_one("{{ if .B }}a{{ if .N }}b{{ end }}c{{ end }}", &D("", 1, true, None)),
            "abc"
        );
        assert_eq!(
            render_one("{{ if .B }}a{{ if .N }}b{{ end }}c{{ end }}", &D("", 0, true, None)),
            "ac"
        );
    }

    #[test]
    fn trim_markers() {
        assert_eq!(render_one("{{- .S -}}", &D("x", 0, false, None)), "x");
        assert_eq!(render_one("  {{ .S }}  ", &D("x", 0, false, None)), "  x  ");
        assert_eq!(render_one("{{ if .B }} {{ .S }} {{ end }}", &D("x", 0, true, None)), " x ");
        assert_eq!(render_one("{{- if .B }} {{ .S }} {{ end -}}", &D("x", 0, true, None)), " x ");
    }

    #[test]
    fn include() {
        let mut files = HashMap::new();
        files.insert("t".to_string(), "A[{{ template \"sub\" . }}]".into());
        files.insert("sub".to_string(), "<{{ .S }}>".into());
        let set = TemplateSet::parse(&files).unwrap();
        let mut out = String::new();
        set.render("t", &D("x<y", 0, false, None), &mut out).unwrap();
        assert_eq!(out, "A[<x&lt;y>]");
    }

    #[test]
    fn missing_field_errors() {
        let mut files = HashMap::new();
        files.insert("t".to_string(), "{{ .Nope }}".into());
        let set = TemplateSet::parse(&files).unwrap();
        let mut out = String::new();
        assert!(set.render("t", &D("", 0, false, None), &mut out).is_err());
    }
}
