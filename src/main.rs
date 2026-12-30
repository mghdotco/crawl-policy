use std::fs;
use std::process;

use crawl_policy::audit::{
    build_matrix, diff_policies, generate_preset, run_audit, AuditInput, AuditReport,
};
use crawl_policy::bots::KNOWN_BOTS;
use crawl_policy::directives::parse_directives_csv;
use crawl_policy::format::{
    format_decision_text, format_diff_text, format_github, format_html, format_json,
    format_matrix_text, format_sarif, format_text, json_escape,
};
use crawl_policy::robots::{normalize_path, parse_robots};
use crawl_policy::sitemap::parse_sitemap;

const VERSION: &str = "1.0.0";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_help();
        process::exit(2);
    }

    let code = match args[1].as_str() {
        "audit" => cmd_audit(&args[2..]),
        "simulate" => cmd_simulate(&args[2..]),
        "matrix" => cmd_matrix(&args[2..]),
        "diff" => cmd_diff(&args[2..]),
        "preset" => cmd_preset(&args[2..]),
        "bots" => cmd_bots(&args[2..]),
        "version" | "-v" | "--version" => {
            println!("crawl-policy v{}", VERSION);
            0
        }
        "help" | "-h" | "--help" => {
            print_help();
            0
        }
        other => {
            eprintln!(
                "Error: unknown command {:?}. Run `crawl-policy --help`.",
                other
            );
            2
        }
    };
    process::exit(code);
}

fn print_help() {
    println!(
        "crawl-policy v{VERSION} — Zero-dependency RFC 9309 robots.txt, XML sitemap & AI-crawler policy auditor.

Usage:
  crawl-policy audit [--robots <file>] [--sitemap <file>] [--directives <csv>] [--paths <p1,p2>] [--origin <url>] [--format text|json|github|sarif|html] [--output <file>] [--strict] [--fail-below <score>]
  crawl-policy simulate --robots <file> --bot <token> --path <url-or-path>
  crawl-policy matrix --robots <file> --paths <p1,p2,...> [--format text|json|html] [--output <file>]
  crawl-policy diff --base-robots <file> --head-robots <file> [--base-sitemap <file>] [--head-sitemap <file>] [--paths <p1,p2>] [--fail-on-regression]
  crawl-policy preset <open|balanced-ai|block-training-allow-search|strict-private> [--sitemap-url <url>]
  crawl-policy bots [--format text|json]
  crawl-policy version

Built by MGH.CO — https://mghdotco.ir"
    );
}

fn read_text(path: &str) -> Result<String, i32> {
    fs::read_to_string(path).map_err(|e| {
        eprintln!("Error reading {}: {}", path, e);
        2
    })
}

fn write_output(content: &str, out_path: Option<&str>) -> Result<(), i32> {
    if let Some(p) = out_path {
        fs::write(p, content).map_err(|e| {
            eprintln!("Error writing {}: {}", p, e);
            2
        })?;
    } else {
        println!("{}", content);
    }
    Ok(())
}

fn parse_paths(raw: Option<&str>) -> Vec<String> {
    match raw {
        Some(s) if !s.trim().is_empty() => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(normalize_path)
            .collect(),
        _ => vec!["/".to_string()],
    }
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, i32> {
    *i += 1;
    match args.get(*i) {
        Some(v) => Ok(v.as_str()),
        None => {
            eprintln!("Error: {} requires a value", flag);
            Err(2)
        }
    }
}

fn cmd_audit(args: &[String]) -> i32 {
    let mut robots_path: Option<&str> = None;
    let mut sitemap_path: Option<&str> = None;
    let mut directives_path: Option<&str> = None;
    let mut paths_arg: Option<&str> = None;
    let mut origin: Option<&str> = None;
    let mut format = "text";
    let mut output: Option<&str> = None;
    let mut strict = false;
    let mut fail_below: Option<i32> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--robots" => match next_val(args, &mut i, "--robots") {
                Ok(v) => robots_path = Some(v),
                Err(c) => return c,
            },
            "--sitemap" => match next_val(args, &mut i, "--sitemap") {
                Ok(v) => sitemap_path = Some(v),
                Err(c) => return c,
            },
            "--directives" => match next_val(args, &mut i, "--directives") {
                Ok(v) => directives_path = Some(v),
                Err(c) => return c,
            },
            "--paths" => match next_val(args, &mut i, "--paths") {
                Ok(v) => paths_arg = Some(v),
                Err(c) => return c,
            },
            "--origin" => match next_val(args, &mut i, "--origin") {
                Ok(v) => origin = Some(v),
                Err(c) => return c,
            },
            "--format" => match next_val(args, &mut i, "--format") {
                Ok(v) => format = v,
                Err(c) => return c,
            },
            "--output" | "-o" => match next_val(args, &mut i, "--output") {
                Ok(v) => output = Some(v),
                Err(c) => return c,
            },
            "--strict" => strict = true,
            "--fail-below" => match next_val(args, &mut i, "--fail-below") {
                Ok(v) => match v.parse::<i32>() {
                    Ok(n) => fail_below = Some(n),
                    Err(_) => {
                        eprintln!("Error: invalid --fail-below value {:?}", v);
                        return 2;
                    }
                },
                Err(c) => return c,
            },
            flag => {
                eprintln!("Error: unknown flag {:?} for audit", flag);
                return 2;
            }
        }
        i += 1;
    }

    if robots_path.is_none() && sitemap_path.is_none() && directives_path.is_none() {
        eprintln!("Error: specify at least one of --robots, --sitemap, or --directives");
        return 2;
    }

    let robots_parsed = match robots_path {
        Some(p) => match read_text(p) {
            Ok(s) => Some(parse_robots(&s)),
            Err(c) => return c,
        },
        None => None,
    };
    let sitemap_parsed = match sitemap_path {
        Some(p) => match read_text(p) {
            Ok(s) => Some(parse_sitemap(&s)),
            Err(c) => return c,
        },
        None => None,
    };
    let directives_parsed = match directives_path {
        Some(p) => match read_text(p) {
            Ok(s) => parse_directives_csv(&s),
            Err(c) => return c,
        },
        None => Vec::new(),
    };

    let paths = parse_paths(paths_arg);
    let report = run_audit(AuditInput {
        robots_source: robots_path,
        robots: robots_parsed.as_ref(),
        sitemap_source: sitemap_path,
        sitemap: sitemap_parsed.as_ref(),
        directives_source: directives_path,
        directives: &directives_parsed,
        paths: &paths,
        origin,
        strict,
    });

    let rendered = match format.to_ascii_lowercase().as_str() {
        "text" => format_text(&report),
        "json" => format_json(&report),
        "github" => format_github(&report),
        "sarif" => format_sarif(&report),
        "html" => format_html(&report),
        other => {
            eprintln!(
                "Error: unsupported format {:?} (text, json, github, sarif, html)",
                other
            );
            return 2;
        }
    };

    if !(format.eq_ignore_ascii_case("github") && rendered.is_empty() && output.is_none()) {
        if let Err(c) = write_output(&rendered, output) {
            return c;
        }
    }

    if let Some(min_score) = fail_below {
        if report.score < min_score {
            return 1;
        }
    }
    if !report.valid {
        return 1;
    }
    0
}

fn cmd_simulate(args: &[String]) -> i32 {
    let mut robots_path: Option<&str> = None;
    let mut bot: Option<&str> = None;
    let mut path: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--robots" => match next_val(args, &mut i, "--robots") {
                Ok(v) => robots_path = Some(v),
                Err(c) => return c,
            },
            "--bot" => match next_val(args, &mut i, "--bot") {
                Ok(v) => bot = Some(v),
                Err(c) => return c,
            },
            "--path" => match next_val(args, &mut i, "--path") {
                Ok(v) => path = Some(v),
                Err(c) => return c,
            },
            flag => {
                eprintln!("Error: unknown flag {:?} for simulate", flag);
                return 2;
            }
        }
        i += 1;
    }

    let (Some(rp), Some(b), Some(p)) = (robots_path, bot, path) else {
        eprintln!("Error: simulate requires --robots, --bot, and --path");
        return 2;
    };
    let raw = match read_text(rp) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let decision = parse_robots(&raw).evaluate(b, p);
    println!("{}", format_decision_text(&decision));
    if decision.allowed {
        0
    } else {
        1
    }
}

fn cmd_matrix(args: &[String]) -> i32 {
    let mut robots_path: Option<&str> = None;
    let mut paths_arg: Option<&str> = None;
    let mut format = "text";
    let mut output: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--robots" => match next_val(args, &mut i, "--robots") {
                Ok(v) => robots_path = Some(v),
                Err(c) => return c,
            },
            "--paths" => match next_val(args, &mut i, "--paths") {
                Ok(v) => paths_arg = Some(v),
                Err(c) => return c,
            },
            "--format" => match next_val(args, &mut i, "--format") {
                Ok(v) => format = v,
                Err(c) => return c,
            },
            "--output" | "-o" => match next_val(args, &mut i, "--output") {
                Ok(v) => output = Some(v),
                Err(c) => return c,
            },
            flag => {
                eprintln!("Error: unknown flag {:?} for matrix", flag);
                return 2;
            }
        }
        i += 1;
    }

    let Some(rp) = robots_path else {
        eprintln!("Error: matrix requires --robots <file>");
        return 2;
    };
    let raw = match read_text(rp) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let paths = parse_paths(paths_arg);
    let parsed = parse_robots(&raw);
    let rendered = match format.to_ascii_lowercase().as_str() {
        "text" => format_matrix_text(&build_matrix(&parsed, &paths), &paths),
        "json" => {
            let report = run_audit(AuditInput {
                robots_source: Some(rp),
                robots: Some(&parsed),
                paths: &paths,
                ..Default::default()
            });
            format_json(&report)
        }
        "html" => {
            let report: AuditReport = run_audit(AuditInput {
                robots_source: Some(rp),
                robots: Some(&parsed),
                paths: &paths,
                ..Default::default()
            });
            format_html(&report)
        }
        other => {
            eprintln!(
                "Error: unsupported matrix format {:?} (text, json, html)",
                other
            );
            return 2;
        }
    };
    if let Err(c) = write_output(&rendered, output) {
        return c;
    }
    0
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut base_robots: Option<&str> = None;
    let mut head_robots: Option<&str> = None;
    let mut base_sitemap: Option<&str> = None;
    let mut head_sitemap: Option<&str> = None;
    let mut paths_arg: Option<&str> = None;
    let mut fail_on_regression = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base-robots" => match next_val(args, &mut i, "--base-robots") {
                Ok(v) => base_robots = Some(v),
                Err(c) => return c,
            },
            "--head-robots" => match next_val(args, &mut i, "--head-robots") {
                Ok(v) => head_robots = Some(v),
                Err(c) => return c,
            },
            "--base-sitemap" => match next_val(args, &mut i, "--base-sitemap") {
                Ok(v) => base_sitemap = Some(v),
                Err(c) => return c,
            },
            "--head-sitemap" => match next_val(args, &mut i, "--head-sitemap") {
                Ok(v) => head_sitemap = Some(v),
                Err(c) => return c,
            },
            "--paths" => match next_val(args, &mut i, "--paths") {
                Ok(v) => paths_arg = Some(v),
                Err(c) => return c,
            },
            "--fail-on-regression" => fail_on_regression = true,
            flag => {
                eprintln!("Error: unknown flag {:?} for diff", flag);
                return 2;
            }
        }
        i += 1;
    }

    let (Some(br), Some(hr)) = (base_robots, head_robots) else {
        eprintln!("Error: diff requires --base-robots and --head-robots");
        return 2;
    };
    let br_raw = match read_text(br) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let hr_raw = match read_text(hr) {
        Ok(s) => s,
        Err(c) => return c,
    };
    let bs = match base_sitemap {
        Some(p) => match read_text(p) {
            Ok(s) => Some(parse_sitemap(&s)),
            Err(c) => return c,
        },
        None => None,
    };
    let hs = match head_sitemap {
        Some(p) => match read_text(p) {
            Ok(s) => Some(parse_sitemap(&s)),
            Err(c) => return c,
        },
        None => None,
    };

    let paths = parse_paths(paths_arg);
    let diff = diff_policies(
        &parse_robots(&br_raw),
        &parse_robots(&hr_raw),
        bs.as_ref(),
        hs.as_ref(),
        &paths,
    );
    println!("{}", format_diff_text(&diff));
    if fail_on_regression && diff.has_regression {
        return 1;
    }
    0
}

fn cmd_preset(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Error: specify a preset (open, balanced-ai, block-training-allow-search, strict-private)");
        return 2;
    }
    let name = &args[0];
    let mut sitemap_url: Option<&str> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--sitemap-url" => match next_val(args, &mut i, "--sitemap-url") {
                Ok(v) => sitemap_url = Some(v),
                Err(c) => return c,
            },
            flag => {
                eprintln!("Error: unknown flag {:?} for preset", flag);
                return 2;
            }
        }
        i += 1;
    }
    match generate_preset(name, sitemap_url) {
        Ok(text) => {
            print!("{}", text);
            0
        }
        Err(msg) => {
            eprintln!("Error: {}", msg);
            2
        }
    }
}

fn cmd_bots(args: &[String]) -> i32 {
    let mut format = "text";
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => match next_val(args, &mut i, "--format") {
                Ok(v) => format = v,
                Err(c) => return c,
            },
            flag => {
                eprintln!("Error: unknown flag {:?} for bots", flag);
                return 2;
            }
        }
        i += 1;
    }

    match format.to_ascii_lowercase().as_str() {
        "json" => {
            let mut out = String::from("[");
            for (idx, b) in KNOWN_BOTS.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&format!(
                    "\n  {{\"token\":{},\"operator\":{},\"category\":{},\"honorsCrawlDelay\":{},\"notes\":{}}}",
                    json_escape(b.token),
                    json_escape(b.operator),
                    json_escape(b.category.as_str()),
                    b.honors_crawl_delay,
                    json_escape(b.notes)
                ));
            }
            out.push_str("\n]");
            println!("{}", out);
            0
        }
        "text" => {
            println!(
                "{:<20} {:<14} {:<13} NOTES",
                "TOKEN", "OPERATOR", "CATEGORY"
            );
            for b in KNOWN_BOTS {
                println!(
                    "{:<20} {:<14} {:<13} {}",
                    b.token,
                    b.operator,
                    b.category.as_str(),
                    b.notes
                );
            }
            0
        }
        other => {
            eprintln!("Error: unsupported format {:?} (text or json)", other);
            2
        }
    }
}
