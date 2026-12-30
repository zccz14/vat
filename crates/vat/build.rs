use std::env;
use std::fs;
use std::path::PathBuf;

const FALLBACK_PANEL_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>vat control panel</title>
<style>
  body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #fff; color: #09090b; margin: 0; padding: 48px 24px; }
  main { max-width: 640px; margin: 0 auto; border: 1px solid #e4e4e7; border-radius: 12px; padding: 28px; }
  h1 { font-size: 20px; margin: 0 0 12px; }
  p { color: #52525b; font-size: 14px; line-height: 1.6; }
  code { background: #f4f4f5; padding: 2px 6px; border-radius: 4px; font-size: 13px; }
</style>
</head>
<body>
  <main>
    <h1>vat control panel bundle not built</h1>
    <p>Build the web frontend with <code>pnpm --dir web build</code> and rebuild <code>vat</code> to embed the full control panel. The HTTP control plane API (<code>/healthz</code>, <code>/v1/profiles</code>, <code>/v1/models</code>, <code>/v1/vats</code>, <code>/v1/meta</code>) is active.</p>
  </main>
</body>
</html>
"#;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist_html = manifest_dir
        .join("..")
        .join("..")
        .join("web")
        .join("dist")
        .join("index.html");
    println!("cargo:rerun-if-changed={}", dist_html.display());

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_html = out_dir.join("panel.html");

    let contents =
        fs::read_to_string(&dist_html).unwrap_or_else(|_| FALLBACK_PANEL_HTML.to_string());
    fs::write(&out_html, contents).expect("write embedded panel.html");
}
