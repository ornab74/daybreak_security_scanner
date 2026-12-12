#!/usr/bin/env python3
"""Daybreak Review Studio | A single-file offline report companion.

Run with Python 3.10 or later and a modern desktop browser.

    python3 daybreak_studio.py
    python3 daybreak_studio.py --no-browser
    python3 daybreak_studio.py --export-html review.html

The launcher writes only the built-in application to a per-user cache and
opens it as a local file. No server, API key or Python packages are needed.
Choose exported reports inside the GUI. Browser storage for local files
varies by browser and profile. Export a project to keep a portable copy.

Optional integration with an existing Daybreak CustomTkinter application
    from daybreak_studio import attach_to_daybreak
    app = App()
    attach_to_daybreak(app)
    app.mainloop()

The tab opens the same offline workspace. It does not start a scan or
transfer the host application's data.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile
import webbrowser


def _cache_directory() -> Path:
    home = Path.home()
    if os.name == "nt":
        root = Path(os.getenv("LOCALAPPDATA") or home / "AppData" / "Local")
    elif sys.platform == "darwin":
        root = home / "Library" / "Caches"
    else:
        root = Path(os.getenv("XDG_CACHE_HOME") or home / ".cache")
    if not root.is_absolute():
        root = home / ".cache"
    folder = root / "DaybreakReviewStudio"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink() or not folder.is_dir():
        raise OSError(f"Expected a private cache folder at {folder}")
    if os.name == "posix":
        metadata = folder.stat()
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise OSError(f"Choose a private cache directory. Check permissions on {folder}")
    return folder


def studio_url() -> str:
    """Prepare the built-in page at a stable file URL for repeat visits."""
    directory = _cache_directory()
    destination = directory / "studio.html"
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_bytes(HTML.encode("utf-8"))
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination.as_uri()


def _open_browser(url: str) -> bool:
    try:
        return webbrowser.open_new_tab(url)
    except (OSError, webbrowser.Error):
        return False


def attach_to_daybreak(app):
    """Add a Review Studio tab once, after the host has created app.tabs."""
    import customtkinter as ctk

    if hasattr(app, "_daybreak_studio_tab"):
        return app._daybreak_studio_tab
    panel = app.tabs.add("Review Studio")
    ctk.CTkLabel(panel, text="Daybreak Review Studio", font=ctk.CTkFont(
        size=23, weight="bold")).pack(pady=(40, 8))
    ctk.CTkLabel(panel, wraplength=520, text=(
        "Export a report from Daybreak, then import it in the local browser workspace. "
        "Opening the workspace leaves the current scan untouched."
    )).pack(padx=24, pady=8)
    status = ctk.CTkLabel(panel, text="Ready to open offline", wraplength=520)
    url_var = ctk.StringVar(value="")
    address = ctk.CTkEntry(panel, textvariable=url_var, state="readonly")

    def launch():
        try:
            url = studio_url()
        except OSError as error:
            status.configure(text=f"Could not prepare the local page. {error}")
            return
        url_var.set(url)
        status.configure(text=("Browser requested. Copy the address if needed."
                               if _open_browser(url) else "Paste this address into your browser."))
        address.pack(padx=32, pady=8, fill="x")

    ctk.CTkButton(panel, text="Open Review Studio", command=launch,
                  width=210, height=40).pack(pady=16)
    status.pack(padx=24)
    app._daybreak_studio_tab = panel
    return panel


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Open Daybreak Review Studio offline. Select your report in the browser."
    )
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--no-browser", action="store_true",
                         help="print the local file URL without launching a browser")
    options.add_argument("--export-html", type=Path, metavar="PATH",
                         help="write the standalone GUI to a new HTML file and exit")
    args = parser.parse_args(argv)
    try:
        if args.export_html:
            output = args.export_html.expanduser().absolute()
            if output.suffix.lower() not in {".htm", ".html"}:
                parser.error("Choose an .html or .htm filename")
            with output.open("xb") as stream:
                stream.write(HTML.encode("utf-8"))
            print(output)
            return 0
        url = studio_url()
    except FileExistsError as error:
        parser.error(f"File already exists. Choose another path for {error.filename}")
    except OSError as error:
        parser.error(str(error))
    print(url, flush=True)
    if not args.no_browser and not _open_browser(url):
        print("Open the file URL above in your browser.", file=sys.stderr)
    return 0


HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>Daybreak · Review Studio</title>
<style>
*{box-sizing:border-box} :root{color-scheme:dark;--bg:#090e16;--bg2:#0c121d;--panel:#101722;--line:#253041;--muted:#99a8bc;--accent:#64e7c4;--violet:#b19bff;--blue:#70b5ff;--yellow:#f0bf75;--red:#ff8592;--text:#e9eef5;--mono:'SFMono-Regular',Consolas,'Liberation Mono',monospace}
body{margin:0;background:var(--bg);font:14px/1.48 'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;color:var(--text);font-variant-numeric:tabular-nums}
button,input,textarea,select{font:inherit;color:inherit}button{background:none;border:0;cursor:pointer;padding:0;transition:background .15s,border-color .15s,color .15s}button:disabled{opacity:.42;cursor:default}button:hover:not(:disabled){color:white}button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:3px}input:not([type=range],[type=checkbox],[type=color]),select,textarea{background:#0b111b;border:1px solid #2a3749;border-radius:8px;min-height:36px;padding:8px 11px;min-width:0;max-width:100%;outline:none}select{cursor:pointer}textarea{display:block;width:100%;line-height:1.55;resize:vertical;min-height:95px}input[type=range],input[type=checkbox]{accent-color:var(--accent);cursor:pointer}input[type=range]{width:100%;margin:6px 0}input:focus,select:focus,textarea:focus{border-color:var(--accent)!important}
input::placeholder,textarea::placeholder{color:#8190a6}label{font-size:12px;color:#b6c2d4;font-weight:550}label>input:not([type=checkbox]),label>textarea,label>select{display:block;margin-top:6px;width:100%;font-weight:400;color:var(--text);font-size:14px}
h1,h2,h3,h4,p{margin:0}h1{font-size:28px;letter-spacing:-1px;line-height:1.25;font-weight:650}h2{font-size:17px;letter-spacing:-.35px;font-weight:620}h3{font-size:15px;font-weight:600}h4{font-size:13px;font-weight:550}p{overflow-wrap:anywhere}small,.smalltext{font-size:12px}.mono,code,kbd{font-family:var(--mono);font-size:12px}kbd{display:inline-block;border:1px solid #344055;padding:1px 5px;border-radius:4px;font-size:11px;color:#aab7ca}b,strong{font-weight:600}
svg{flex-shrink:0;vertical-align:middle}.row,.spread,.btn,.pill,.ico,.brand,.nav,.tab,.kpi,.search,.seg,.top,.logo{display:flex;align-items:center;gap:10px;min-width:0}.spread,.top{justify-content:space-between}.wrap{flex-wrap:wrap}.col{display:flex;flex-direction:column;gap:14px;min-width:0}.grow{flex:1;min-width:0}.right{text-align:right}.muted{color:var(--muted)}.mint{color:var(--accent)}.clip{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}.break{overflow-wrap:anywhere;word-break:break-word}.spacer{flex:1}.eyebrow{font-size:10.5px;line-height:1.3;text-transform:uppercase;letter-spacing:1.35px;color:#8c9bb2;font-weight:650}.pair,.thirds,.split,.stats,.layout{display:grid;gap:16px;align-items:start;grid-template-columns:repeat(2,minmax(0,1fr))}.thirds{grid-template-columns:repeat(3,minmax(0,1fr))}.split{grid-template-columns:minmax(0,1fr) minmax(295px,29%);align-items:stretch}.stats{grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.layout{grid-template-columns:240px minmax(0,1fr)}.pad{padding:20px}.tight{gap:6px}.mt{margin-top:16px}.mb{margin-bottom:16px}.gap{gap:20px}hr,.line{width:100%;height:1px;background:var(--line);border:0;margin:0}.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;min-width:0}.sub{background:#0c131d;border:1px solid #222e3e;border-radius:10px;padding:14px}.btn,.ico,.tab{font-weight:550;font-size:13px;border-radius:8px;gap:7px;justify-content:center;white-space:nowrap;min-height:37px;padding:0 14px;border:1px solid #303d50;background:#182130;color:#d6dfed}.btn:hover:not(:disabled),.ico:hover:not(:disabled),.tab:hover,.nav:hover{background:#202e3e;border-color:#43526a}.btn.primary{background:var(--accent);color:#072b26;border-color:var(--accent);font-weight:650}.btn.primary:hover:not(:disabled){color:#041e1b;background:#8df5d6}.btn.small,.ico{min-height:31px;font-size:12px;padding:0 10px}.ico{padding:0;min-width:32px}.ghost{background:transparent;border-color:transparent;color:#acbbce}.danger{color:#ff99a6}.pill{display:inline-flex;padding:4px 9px;border-radius:6px;background:#1d2838;color:#bfcee1;font-size:11px;gap:6px;line-height:1.25;white-space:nowrap;font-weight:550}.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;flex-shrink:0}.seg{display:inline-flex;gap:3px;background:#0a101a;border-radius:9px;padding:3px;border:1px solid #273243;flex-wrap:wrap}.tab{min-height:28px;background:none;border-color:transparent;color:#93a3ba;padding:0 10px;font-size:12px;border-radius:6px}.tab.on{color:#edfffa;background:#243342;border-color:#314559}.track{height:6px;background:#202d3e;border-radius:6px;overflow:hidden;display:flex;flex-shrink:0}.track>i{height:100%;display:block;border-radius:5px;transition:width .4s}.note{padding:12px 14px;background:#11252a;border:1px solid #1f4143;border-radius:9px;font-size:13px;color:#abdcd5}.empty{padding:35px 15px;text-align:center;color:var(--muted);font-size:13px}.empty svg{display:block;margin:0 auto 12px;color:#6585a1}.pre{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.7;font-size:14px;color:#c4d0df}
#rail{width:206px;position:fixed;inset:0 auto 0 0;background:#0c121c;border-right:1px solid #202a39;display:flex;flex-direction:column;z-index:10;padding:0 14px 18px;overflow-y:auto}.brand{height:74px;padding:0 8px;flex-shrink:0;font-size:21px;letter-spacing:-.75px;font-weight:670;gap:10px}.logo{color:var(--accent)}.brand small{display:block;font-size:10px;text-transform:uppercase;color:#8798ad;letter-spacing:1.9px;font-weight:600;margin-top:-3px}.nav{width:100%;padding:11px 13px;margin:2px 0;gap:12px;color:#a1b0c5;font-size:14px;font-weight:500;border-radius:9px;text-align:left;position:relative}.nav.on{color:var(--accent);background:#14302f}.nav.on:before{content:'';position:absolute;width:3px;height:20px;left:0;top:11px;border-radius:3px;background:var(--accent)}.navsection{padding:26px 12px 9px;color:#728399}.railfoot{padding:16px 9px 0;border-top:1px solid #233042;margin-top:22px}.railfoot p{font-size:12px;color:#8293a9;margin:4px 0 0 17px}.app{margin-left:206px}.top{height:67px;border-bottom:1px solid #202a39;padding:0 30px;gap:14px;background:#0c121ceb;backdrop-filter:blur(18px);position:sticky;top:0;z-index:6}.search{background:#101824;color:#91a1b6;padding:8px 11px;font-size:13px;border-radius:8px;border:1px solid #243143;width:clamp(150px,20vw,325px)}.workspace{padding:26px 30px 36px;max-width:1770px;margin:auto}.heading{margin-bottom:21px;gap:14px}.heading p{font-size:13px;margin-top:5px;color:#98a9c0}.project{max-width:28vw;gap:8px;font-weight:550}.project i{color:#7b8ca3;font-style:normal;font-weight:400}.kpi{padding:17px 18px;justify-content:space-between;gap:8px;align-items:center;min-height:115px;overflow:hidden}.kpi .label{font-size:13px;color:#b7c5d8;font-weight:500;white-space:nowrap}.big{font-size:29px;font-weight:620;line-height:1.25;letter-spacing:-.9px;margin:5px 0}.big span{font-size:16px;color:var(--muted);font-weight:400;letter-spacing:0}.kpi small{display:block;white-space:nowrap;color:#91a3ba}.ring{position:relative;display:grid;place-items:center;flex-shrink:0}.ring>*{grid-area:1/1}.ring b{font-size:12px}.chart{display:flex;gap:3px;align-items:end;height:45px}.chart i{width:5px;border-radius:2px}
.surface{background:#0d131e;display:flex;flex-direction:column;overflow:hidden}.surface .band{padding:15px 17px 8px;position:relative;z-index:1}.stage{position:relative;flex:1;min-height:312px;overflow:hidden}.stage canvas{display:block;width:100%;height:100%;position:absolute;inset:0;touch-action:none}.tools{position:absolute;right:14px;top:12px;gap:4px}.tools .ico{background:#111c2bec;border-color:#2b3949;color:#becbde}.tools .ico.active{background:#174136;color:var(--accent)}.legend{border-top:1px solid #212b39;padding:13px 18px;gap:15px;font-size:12px;color:#b3c1d4}.legend .row{gap:6px}.legend i{width:8px;height:8px;display:inline-block;border-radius:2px}.surfaceHint{position:absolute;bottom:9px;left:17px;color:#8c9eb7;font-size:11px;pointer-events:none}.inspector{padding:18px 19px;gap:14px;display:flex;flex-direction:column}.inspector h2{font-size:19px;overflow-wrap:anywhere}.inspector .mono{color:#92a3bd;font-size:12px}.detailrow{display:flex;justify-content:space-between;align-items:center;font-size:13px;gap:9px}.detailrow>span:first-child{color:#97a9c2}.docico{display:grid;place-items:center;background:#192d38;border:1px solid #26404a;border-radius:10px;width:38px;height:40px;flex-shrink:0;color:#6de8cd}.toolbar{padding:15px 18px;gap:14px;flex-wrap:wrap}.tablewrap{overflow:auto}table{border-collapse:collapse;text-align:left;width:100%;font-size:13px}th,td{padding:12px 18px;white-space:nowrap;border-top:1px solid #212b3a}th{background:#0e1520;color:#8fa2ba;font-size:12px;font-weight:500}tr[data-act]{cursor:pointer;outline-offset:-3px}tbody tr:hover,tbody tr.active{background:#16232e}td .clip{max-width:245px}.pagefoot{padding:11px 18px;border-top:1px solid var(--line);font-size:12px;color:#91a4bc}.filelist{overflow:auto;max-height:calc(100vh - 204px)}.fileitem{padding:13px 15px;width:100%;text-align:left;display:block;border-bottom:1px solid #222d3d}.fileitem:hover,.fileitem.on{background:#192937}.fileitem.on{box-shadow:inset 3px 0 var(--accent)}.fileitem small{display:block;margin-top:4px;color:var(--muted)}.sticky{position:sticky;top:85px}.timeline{padding:0 0 0 21px;border-left:1px solid #344253;margin-left:5px}.event{position:relative;margin-bottom:20px}.event:before{content:'';position:absolute;left:-26px;top:6px;width:9px;height:9px;border-radius:50%;background:#67dfc4;box-shadow:0 0 0 4px var(--panel)}.section{margin-top:17px}
dialog{background:var(--panel);border:1px solid #354254;color:inherit;border-radius:16px;width:min(92vw,540px);padding:0;box-shadow:0 24px 90px #0009;max-height:88vh;overflow:auto}dialog::backdrop{background:#03070ebb;backdrop-filter:blur(5px)}dialog .titlebar{padding:18px 22px;border-bottom:1px solid var(--line)}dialog form{padding:20px 22px}.foot{padding-top:16px;justify-content:flex-end;border-top:1px solid var(--line);margin-top:3px}.cmd{display:flex;align-items:center;gap:10px;text-align:left;padding:11px;border-radius:8px;width:100%;color:#c4d2e4}.cmd:hover,.cmd:focus{background:#1a2b38}.cmd b{font-size:13px}#toast{position:fixed;bottom:25px;left:50%;transform:translateX(-50%);z-index:60;box-shadow:0 8px 40px #0007;max-width:90%;background:#1d3242;color:#f3f9ff;padding:12px 18px;border:1px solid #3c5469;border-radius:10px}#tip{position:fixed;z-index:30;pointer-events:none;padding:10px 13px;background:#172131f5;border-radius:8px;border:1px solid #42566b;box-shadow:0 6px 22px #0005;font-size:12px;max-width:300px;overflow-wrap:anywhere}.mobile{display:none}[hidden]{display:none!important}::-webkit-scrollbar{width:8px;height:8px}::-webkit-scrollbar-thumb{background:#313e50;border-radius:5px}
@media(min-width:1580px){.stage{min-height:405px}.kpi{padding:22px}.workspace{padding:32px 38px}.inspector{gap:19px}.split{grid-template-columns:1fr 355px}}
@media(max-width:1280px){#rail{width:184px;padding-left:10px;padding-right:10px}.app{margin-left:184px}.workspace{padding:22px 20px}.top{padding:0 20px}.stats,.split{gap:12px}.kpi{padding:14px}.chart i{width:4px}.kpi .ring svg{width:46px}.surface .band{gap:6px;flex-wrap:wrap}.tab{padding:0 8px}.legtext{display:none}}
@media(max-width:1130px){.kpi .ring,.kpi .chart{display:none}.kpi{min-height:100px}.layout{grid-template-columns:190px minmax(0,1fr)}.project i{display:none}.surfaceHint{display:none}.thirds{grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}}
@media(max-width:970px){.mobile{display:flex}#rail{display:none;width:216px;box-shadow:22px 0 80px #0008}#rail.show{display:flex}.app{margin-left:0}.top{padding:0 14px}.split{grid-template-columns:1fr}.inspector{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));align-items:center}.inspector hr{display:none}.stage{min-height:375px}.top .search{width:auto}.search span,.search kbd{display:none}.workspace{padding:20px 15px}.project{max-width:35vw}}
@media(max-width:720px){.stats{grid-template-columns:1fr 1fr}.kpi .big{font-size:24px}.pair,.thirds,.layout{grid-template-columns:1fr}.layout>.sticky{position:static}.filelist{max-height:165px}.toolbar,.heading{flex-wrap:wrap}.workspace{padding:17px 12px}.top{height:58px;gap:5px}.top .btn{padding:0 9px}.top .row{gap:5px}.hideSmall,.top .project svg{display:none}.project{max-width:30vw}.project .clip{font-size:12px}.brand{font-size:19px}.heading h1{font-size:24px}.kpi small{font-size:11px}.kpi{padding:12px}.kpi .label{font-size:12px}.tabs{overflow:auto}.stage{min-height:285px}.surface .band{padding:12px}.tab{font-size:11px}.inspector{display:flex;align-items:stretch}.legend{gap:10px;flex-wrap:wrap;font-size:11px}.pad{padding:15px}.toolbar .row{flex-wrap:wrap}.chart{display:none}.seg{gap:1px}.big{font-size:24px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
.ico.ghost.mint{color:var(--accent);background:#19352f}
.models .mcard>.btn{margin-top:12px;width:100%}
#rail .nav.on svg{stroke-width:1.95}
#modal input[type="file"]{font-size:12px}
button[data-act="citation"]{text-decoration:underline;text-underline-offset:3px}
@media(max-width:460px){.top .btn.primary{font-size:12px}.project{max-width:24vw}.stage{min-height:260px}.surface .tools{right:6px}.tools .ico{min-height:28px;min-width:28px}.kpi .label,.kpi small{white-space:normal}.kpi{min-height:112px}.kpi .big{font-size:22px}.stats{gap:9px}.top .row{gap:3px}.top .search{padding:8px}.inspector h2{font-size:17px}.layout .row{flex-wrap:wrap}.layout .row.tight{flex-wrap:nowrap}}
</style></head><body spellcheck="false">
<aside id="rail"></aside><div class="app"><header class="top" id="top"></header><main class="workspace" id="main"></main></div>
<dialog id="modal"></dialog><div id="toast" role="status" hidden></div><div id="tip" hidden></div>
<input id="picker" type="file" hidden><script>
'use strict';
/* MODULES */

/* ===== IMPORT ===== */
/* Offline adapters for existing Daybreak, SARIF and Codex review exports. */
function parseReport(text, filename) {
  const object = v => !!v && typeof v === 'object' && !Array.isArray(v);
  const value = (...args) => {
    for (const v of args) {
      if (typeof v === 'string' && v.trim()) return v;
      if (typeof v === 'number' && Number.isFinite(v)) return String(v);
    }
    return '';
  };
  const message = v => value(v?.text, v?.markdown, v);
  const lineNumber = v => {
    const n = Number(value(v));
    return Number.isSafeInteger(n) && n > 0 ? n : 0;
  };
  const name = value(filename, 'Imported review');
  const records = [];
  let chars = 0;
  function add(r) {
    if (records.length >= 5000) throw Error('More than 5,000 records. Split the report before importing.');
    chars += r.path.length + r.title.length + r.detail.length + r.sourceId.length + r.owner.length + r.rule.length;
    if (chars > 20000000) throw Error('Expanded report exceeds 20 million characters. Import smaller reports.');
    records.push(r);
  }
  if (typeof text !== 'string' || !text.trim()) throw Error('This report is empty.');
  text = text.replace(/^\uFEFF/, '');
  if (/\.(?:txt|md|markdown)$/i.test(name)) {
    add({path:name, title:name, detail:text, severity:'Unknown', line:0, rule:'', owner:'', status:'Open', sourceId:''});
    return {name, records};
  }
  let doc;
  try { doc = JSON.parse(text); }
  catch { throw Error('Invalid JSON. For plain review notes use a .txt or .md file.'); }
  const levels = new Map([['error','High'], ['warning','Medium'], ['note','Info'], ['none','Info']]);
  const severities = new Map(['Critical','High','Medium','Low','Info','Unknown'].map(v => [v.toLowerCase(),v]));
  severities.set('informational','Info');
  function row(f, run) {
    const index = records.length + 1;
    if (!object(f)) throw Error('Expected an object at record ' + index + '.');
    const descriptor = run?.rules.get(f.ruleId) || run?.list[f.ruleIndex];
    const loc = f.locations?.[0]?.physicalLocation;
    const artifact = loc?.artifactLocation;
    const path = value(artifact?.uri, run?.artifacts?.[artifact?.index]?.location?.uri,
      f.path, f.file, f.file_path, f.filename, f.code_location?.absolute_file_path, f.code_location?.file_path, f.location?.path);
    const line = lineNumber(loc?.region?.startLine ?? f.line ?? f.start_line ?? f.code_location?.line_range?.start ?? f.location?.line);
    const rule = value(f.rule_id, f.ruleId, descriptor?.id, f.rule, f.check_id);
    const msg = message(f.message) || message(descriptor?.messageStrings?.[f.message?.id]);
    const body = value(f.detail, f.body, f.description, msg, f.summary);
    const title = value(f.title, message(descriptor?.shortDescription), body.split('\n',1)[0].slice(0,150), rule);
    if (!title && !value(f.evidence, f.guidance)) throw Error('Missing description or rule in record ' + index + '.');
    const declared = value(f.severity, f.properties?.severity, descriptor?.properties?.severity);
    const level = value(f.level, descriptor?.defaultConfiguration?.level);
    const severity = (declared ? severities.get(declared.trim().toLowerCase()) : levels.get(level)) || 'Unknown';
    const statusText = value(f.status, f.review_status, f.properties?.status);
    const baseline = f.suppressed === true || (Array.isArray(f.suppressions) && f.suppressions.some(s =>
      s?.status === 'accepted' || (!s?.status && s?.justification === 'baseline')));
    let status = baseline ? 'Accepted' : 'Open';
    switch (statusText.trim().toLowerCase()) {
      case 'open': status = 'Open'; break;
      case 'in review': case 'in_review': case 'in-review': status = 'In review'; break;
      case 'resolved': case 'fixed': status = 'Resolved'; break;
      case 'accepted': case 'accepted risk': status = 'Accepted'; break;
    }
    const metadata = [
      ['Engine', value(f.engine, run?.driver)],
      ['Severity', declared], [run ? 'SARIF level' : 'Level', level],
      ['Confidence', value(f.confidence, f.confidence_score)], ['Priority', value(f.priority)],
      ['Column', value(f.column, loc?.region?.startColumn)], ['Original status', statusText],
      ['Suppression', baseline ? 'Accepted or baseline' : '']
    ].filter(([,v]) => v).map(([k,v]) => k + ': ' + v).join(' · ');
    const evidence = message(f.evidence);
    const guidance = value(f.guidance, f.recommendation, f.remediation, message(descriptor?.help));
    const detail = [body || title, evidence && 'Evidence\n'+evidence, guidance && !body.includes(guidance) && 'Guidance\n'+guidance, metadata]
      .filter(Boolean).join('\n\n');
    const sourceId = value(f.fingerprint, f.partialFingerprints?.primaryLocationLineHash, f.sourceId, f.id, f.guid);
    add({path:path || '(report level)', title:title || 'Review entry', detail, severity, line, rule,
      owner:value(f.owner, f.assignee, f.properties?.owner), status, sourceId});
  }
  if (object(doc) && Object.hasOwn(doc, 'runs')) {
    if (doc.version && doc.version !== '2.1.0') throw Error('Only SARIF version 2.1.0 is supported.');
    if (!Array.isArray(doc.runs)) throw Error('Expected a SARIF runs array.');
    for (const run of doc.runs) {
      if (!object(run) || !Array.isArray(run.results)) throw Error('Each SARIF run must include a results array.');
      const driver = run.tool?.driver;
      const list = Array.isArray(driver?.rules) ? driver.rules : [];
      const rules = new Map();
      for (const item of list) if (typeof item?.id === 'string') rules.set(item.id, item);
      const context = {driver:driver?.name, rules, list, artifacts:run.artifacts};
      for (const f of run.results) row(f, context);
    }
  } else {
    const entries = Array.isArray(doc) ? doc : doc?.findings ?? doc?.results ?? doc?.review?.findings ?? doc?.issues ?? doc?.records;
    if (!Array.isArray(entries)) throw Error('Expected a Daybreak or Codex findings array, SARIF runs, or a list of review records.');
    for (const f of entries) row(f);
  }
  if (!records.length) throw Error('This report contains no review records.');
  return {name, records};
}


/* ===== TERRAIN ===== */
// Axonometric treemap. The recursive order also gives a valid back-to-front
// traversal for every camera angle, even when neighboring plots differ in size.
function drawTerrain(canvas, tiles, options = {}) {
  const ctx = canvas.getContext('2d'), folders = new Map(), base = document.createElement('canvas');
  let w, h, dpr, scale, originX, originY, plots, hit = [], hovered = null, stopped = false;
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const theta = ((Number(options.angle) || 0) + 32) * Math.PI / 180;
  const sn = Math.sin(theta), cs = Math.cos(theta);
  const zoom = clamp(Number(options.zoom) || 1, 0.35, 5);
  const clip = x => Math.round(clamp(x, 0, 255));
  function rgb(hex) {
    let v = String(hex || '').replace(/^#/, '');
    if (v.length === 3) v = v.replace(/./g, '$&$&');
    const c = /^[0-9a-f]{6}$/i.test(v) ? parseInt(v, 16) : 0x54bbdf;
    return [c >> 16, c >> 8 & 255, c & 255];
  }
  const tone = (c, k, light = 0, a = 1) => 'rgba(' + c.map(n => clip(n*k+light)).join(',') + ',' + a + ')';
  for (const row of tiles) {
    let hash = 0;
    for (const ch of String(row.id)) hash = Math.imul(hash ^ ch.charCodeAt(0), 16777619);
    const weight = .72 + ((hash >>> 0) % 100) / 155;
    const group = row.group || '';
    if (!folders.has(group)) folders.set(group, {weight: 0, rows: []});
    const f = folders.get(group);
    f.rows.push({row, weight, c: rgb(row.color), v: clamp(Number(row.value) || 0, 0, 1)});
    f.weight += weight;
  }
  const unit = Math.min(19, Math.sqrt(7600 / Math.max(1, tiles.length)));
  function divide(items, x, y, a, b) {
    if (!items.length) return;
    if (items.length === 1) {
      const obj = items[0];
      if (obj.rows) {
        const pad = Math.min(unit*.087, a*.05, b*.05);
        divide(obj.rows, x+pad, y+pad, a-pad*2, b-pad*2);
      } else {
        const g = Math.min(unit*.021, a*.05, b*.05);
        plots.push({...obj, x:x+g, y:y+g, a:a-2*g, b:b-2*g, z:unit*(.27+.53*obj.v)});
      }
      return;
    }
    const sum = items.reduce((n,t) => n+t.weight, 0);
    let i = 1, p = items[0].weight;
    while (i < items.length-1 && 2*p+items[i].weight <= sum) p += items[i++].weight;
    const r = p / sum, alongX = a >= b;
    const left = () => divide(items.slice(0,i),x,y,alongX?a*r:a,alongX?b:b*r);
    const right = () => divide(items.slice(i),alongX?x+a*r:x,alongX?y:y+b*r,alongX?a*(1-r):a,alongX?b:b*(1-r));
    if ((alongX ? sn : cs) > 0) { left(); right(); } else { right(); left(); }
  }
  const tilt = .425;
  function project(x,y,z=0) {
    return [originX + scale*(cs*x-sn*y), originY + scale*(tilt*(sn*x+cs*y)-z)];
  }
  function path(c, points, fill, edge, width=.8) {
    c.beginPath(); c.moveTo(...points[0]);
    for (let i=1;i<points.length;i++) c.lineTo(...points[i]);
    c.closePath();
    if (fill) { c.fillStyle = fill; c.fill(); }
    if (edge) { c.strokeStyle = edge; c.lineWidth = width; c.stroke(); }
  }
  function line(c, a,b, ink, width=.65) {
    c.beginPath(); c.moveTo(...a); c.lineTo(...b);
    c.strokeStyle = ink; c.lineWidth=width; c.stroke();
  }
  function background() {
    const bg = base.getContext('2d');
    base.width = canvas.width; base.height = canvas.height;
    bg.scale(dpr,dpr);
    const r = Math.hypot(w,h)/2;
    const glow = bg.createRadialGradient(w*.5,h*.48,0,w*.5,h*.48,r);
    glow.addColorStop(0,'#192c45'); glow.addColorStop(.72,'#0f1928'); glow.addColorStop(1,'#0d131e');
    bg.fillStyle=glow; bg.fillRect(0,0,w,h);
    // The grid rotates with the scene and fades at the canvas edges.
    const step = Math.max(6,18/scale), n=Math.ceil(r/(scale*tilt*step))+4;
    for (let i=-n; i<=n; i++) {
      const ink = i%4 ? 'rgba(123,174,222,.095)' : 'rgba(123,174,222,.15)';
      line(bg,project(i*step,-n*step),project(i*step,n*step),ink,.55);
      line(bg,project(-n*step,i*step),project(n*step,i*step),ink,.55);
      for (let j=-n;j<=n;j++) {
        const [x,y]=project(i*step,j*step);
        if(x<0||x>w||y<0||y>h) continue;
        const major = i%4===0 && j%4===0;
        bg.fillStyle = major?'#4e718c':'#30465f';
        if(major) {bg.fillRect(x-2,y-.4,4,.8); bg.fillRect(x-.4,y-2,.8,4);}
        else bg.fillRect(x-.7,y-.7,1.4,1.4);
      }
    }
    const fade=bg.createRadialGradient(w/2,h*.52,r*.35,w/2,h*.52,r);
    fade.addColorStop(0,'rgba(13,19,30,0)'); fade.addColorStop(1,'#0d131e');
    bg.fillStyle=fade; bg.fillRect(0,0,w,h);
    for (const {x,y,a,b,c} of plots) {
      const p = [project(x,y),project(x+a,y),project(x+a,y+b),project(x,y+b)];
      bg.shadowColor=tone(c,1,0,.5);
      bg.shadowBlur=Math.min(32,scale*unit*.35)*dpr;
      bg.shadowOffsetY=3*dpr;
      path(bg,p,'#081320');
    }
    bg.shadowBlur = bg.shadowOffsetY = 0;
  }
  function block(t) {
    const {x,y,a,b,c,row}=t;
    const active = hovered===row.id, marked = row.selected || active;
    const lift = (active ? 4 : marked ? 2 : 0) / scale;
    const floor = [project(x,y),project(x+a,y),project(x+a,y+b),project(x,y+b)];
    const top = floor.map(([u,v])=>[u,v-(t.z+lift)*scale]);
    const sm = scale*Math.min(a,b) < 21;
    const bright = active ? .18 : 0;
    const faces = [];
    function side(i,j,k) {
      const p=top[i], q=top[j], bot=floor[i], face=[p,q,floor[j],bot];
      const dx=q[0]-p[0], dy=q[1]-p[1], slope=dx?dy/dx:0;
      const rise=(bot[1]-p[1])/(1+slope*slope);
      if (Math.abs(dx)<.002) return;
      const grad=ctx.createLinearGradient(...p,p[0]-slope*rise,p[1]+rise);
      grad.addColorStop(0,tone(c,k+.16+bright,5));
      grad.addColorStop(.15,tone(c,k+bright,3));
      grad.addColorStop(.95,tone(c,k*.35,6));
      grad.addColorStop(1,tone(c,.16,7));
      path(ctx,face,grad,tone(c,.8,4,.45),.7);
      if (!sm) {
        for (let i=4;i<bot[1]-p[1]-1;i+=5) {
          line(ctx,[p[0],p[1]+i],[q[0],q[1]+i],tone(c,1,20,.18),.5);
        }
      }
      faces.push(face);
    }
    if (sn>0) side(1,2,.40); else side(0,3,.40);
    if (cs>0) side(3,2,.63); else side(0,1,.63);
    const left=Math.min(...top.map(p=>p[0])),right=Math.max(...top.map(p=>p[0]));
    const back=Math.min(...top.map(p=>p[1])), front=Math.max(...top.map(p=>p[1]));
    const g=ctx.createLinearGradient((left+right)*.5-(right-left)*.08,back,(left+right)*.5+(right-left)*.08,front);
    g.addColorStop(0,tone(c,1+bright,32));
    g.addColorStop(.4,tone(c,.96+bright,7));
    g.addColorStop(1,tone(c,.76+bright));
    if(marked) {
      ctx.shadowBlur=10*dpr;
      ctx.shadowColor=tone(c,1,50,.85);
    }
    path(ctx,top,g,tone(c,1.15,35,.94),sm ? .55 : 1.1);
    ctx.shadowBlur=0;
    if(marked) {
      path(ctx,top,null,'#fff',sm?1.5:2.1);
      if(!sm) {
        const ax=(left+right)/2, ay=(front+back)/2;
        const inner=top.map(([x,y])=>[ax+(x-ax)*.83,ay+(y-ay)*.83]);
        path(ctx,inner,null,'rgba(255,255,255,.7)',.85);
      }
      const j=top.findIndex(p=>p[1]===front);
      line(ctx,top[j],floor[j],'rgba(255,255,255,.7)',1);
    }
    hit.push({id: row.id, faces: [...faces,top]});
  }
  function render() {
    hit=[];
    ctx.drawImage(base,0,0,w,h);
    ctx.lineJoin='round';
    for (const t of plots) block(t);
  }
  function resize() {
    if (stopped) return;
    const bounds=canvas.getBoundingClientRect();
    w=bounds.width; h=bounds.height;
    if (w<2||h<2) return;
    dpr=clamp(window.devicePixelRatio||1,1,2);
    canvas.width=Math.round(w*dpr); canvas.height=Math.round(h*dpr);
    ctx.setTransform(dpr,0,0,dpr,0,0);
    plots=[];
    divide([...folders.values()],-50,-38,100,76);
    const sx=100*Math.abs(cs)+76*Math.abs(sn), sy=tilt*(100*Math.abs(sn)+76*Math.abs(cs));
    const high=Math.max(0,...plots.map(p=>p.z));
    scale=Math.min(w*.90/sx,h*.89/(sy+high))*zoom;
    originX=w*.5; originY=h*.5+scale*high*.5;
    background(); render();
  }
  function locate(px,py) {
    for (let n=hit.length-1;n>=0;n--) {
      for (const face of hit[n].faces) {
        let inside=false;
        for(let i=0,j=face.length-1;i<face.length;j=i++) {
          const [a,b]=face[i], [c,d]=face[j];
          if((b>py)!==(d>py) && px < (c-a)*(py-b)/(d-b)+a) inside=!inside;
        }
        if(inside) return hit[n].id;
      }
    }
    return null;
  }
  function pointer(e) {
    if(stopped) return;
    const b=canvas.getBoundingClientRect(), x=e.clientX-b.left,y=e.clientY-b.top;
    const id=e.type==='pointerleave'?null:locate(x,y);
    if(e.type==='click') {
      if(id!==null) options.onPick?.(id,e);
      return;
    }
    if(hovered!==id) {
      hovered=id;
      canvas.style.cursor=id===null?'':'pointer';
      render();
    }
    options.onHover?.(id,x,y);
  }
  const events=['pointermove','pointerleave','click'];
  for(const type of events) canvas.addEventListener(type,pointer);
  const ro=new ResizeObserver(resize);
  ro.observe(canvas);
  resize();
  return () => {
    stopped=true;
    ro.disconnect();
    for(const type of events) canvas.removeEventListener(type,pointer);
    canvas.style.cursor='';
    base.width=base.height=0;
  };
}


/* ===== BASE ===== */
const $ = s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc = s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=n=>Number(n).toLocaleString('en-US'), compact=n=>n>=1000?(n/1000).toFixed(n%1000===0?0:1)+'k':fmt(n);
const clamp=(x,a,b)=>Math.min(b,Math.max(a,x)), pct=(a,b)=>b?Math.round(a*100/b):0;
const now=()=>new Date().toISOString(), date=t=>new Date(t).toLocaleString(undefined,{month:'short',day:'numeric',year:'numeric',hour:'2-digit',minute:'2-digit'});
const leaf=p=>p.split(/[\\/]/).pop()||p, dir=p=>p.slice(0,p.length-leaf(p).length)||'./';
const paths={
atlas:'M3 7l5-3 8 3 5-3v13l-5 3-8-3-5 3z M8 4v13 M16 7v13',layers:'M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5',
budget:'M3 7a2 2 0 012-2h14v4H5a2 2 0 01-2-2v11a2 2 0 002 2h16V9h-2 M21 13h-5a1 1 0 000 3h5',
context:'M9 5H4v14h5 M15 5h5v14h-5 M8 9h8 M8 12h5 M8 15h7',
evidence:'M12 3l8 4v10l-8 4-8-4V7z M4 7l8 5 8-5 M12 12v9 M8 5l8 5',
cpu:'M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
clock:'M21 12a9 9 0 11-9-9 9 9 0 019 9z M12 7v5l3 2',history:'M3 12a9 9 0 119 9 9 9 0 01-7-3 M3 5v7h6 M12 7v5l4 2',
reports:'M5 3h10l4 4v14H5z M9 17v-3m3 3v-7m3 7v-5',
file:'M5 3h9l5 5v13H5z M14 3v5h5 M9 13h6 M9 16h4',folder:'M3 5h7l2 2h9v12H3z M3 10h18',
search:'M18 10a7 7 0 11-14 0 7 7 0 0114 0z M15 15l6 6',plus:'M5 12h14 M12 5v14',minus:'M5 12h14',x:'M6 6l12 12M18 6L6 18',
up:'M6 15l6-6 6 6',down:'M6 9l6 6 6-6',next:'M9 6l6 6-6 6',prev:'M15 6l-6 6 6 6',arrow:'M4 12h16m-6-6l6 6-6 6',
menu:'M3 6h18M3 12h18M3 18h18',check:'M4 12l5 5L20 6',pause:'M8 5v14M16 5v14',play:'M6 4l14 8-14 8z',
download:'M12 3v12m-5-5l5 5 5-5 M4 16v4h16v-4',upload:'M12 16V3m-5 5l5-5 5 5 M4 16v4h16v-4',
settings:'M3 7h8m4 0h6M3 17h4m4 0h10 M15 7a2 2 0 11-4 0 2 2 0 014 0 M11 17a2 2 0 11-4 0 2 2 0 014 0',
help:'M21 12a9 9 0 11-18 0 9 9 0 0118 0 M9 9a3 3 0 116 0c0 2-3 2-3 5 M12 17h.01',
lock:'M5 10h14v11H5z M8 10V7a4 4 0 018 0v3 M12 14v3',shield:'M12 2l8 4v6c0 4-3 7-8 10-5-3-8-6-8-10V6z M8 12l3 3 5-6',
paint:'M9 12l10-10 3 3-10 10z M9 12c-6 0-3 7-7 8 6 2 10-1 10-5',
rotate:'M4 11a8 8 0 118 9 M4 5v6h6',reset:'M4 9V4h5m6 0h5v5m0 6v5h-5m-6 0H4v-5',bookmark:'M6 3h12v18l-6-4-6 4z',
edit:'M4 16L17 3l4 4L8 20H4z M14 6l4 4',save:'M4 4h13l3 3v13H4z M8 4v6h8V4 M8 20v-6h8v6',
grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
};
function icon(name,size=18){return '<svg width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="'+(paths[name]||paths.file)+'"/></svg>'}
const btn=(label,a,i='',c='',v='')=>'<button type="button" class="btn '+c+'" data-act="'+a+'" data-v="'+esc(v)+'">'+(i?icon(i,16):'')+esc(label)+'</button>';
const ib=(i,a,label,v='',c='')=>'<button type="button" aria-label="'+esc(label)+'" title="'+esc(label)+'" class="ico '+c+'" data-act="'+a+'" data-v="'+esc(v)+'">'+icon(i,16)+'</button>';
const opt=(list,val)=>list.map(x=>'<option '+(x===val?'selected':'')+'>'+esc(x)+'</option>').join('');
const bar=(p,c='var(--accent)')=>'<div class="track" role="meter" aria-valuenow="'+clamp(p,0,100)+'" aria-valuemin="0" aria-valuemax="100"><i style="width:'+clamp(p,0,100)+'%;background:'+c+'"></i></div>';
const head=(t,p,a='')=>`<div class="spread heading"><div><h1>${esc(t)}</h1><p>${esc(p)}</p></div><div class="row wrap">${a}</div></div>`;
const row=(label,v)=>`<div class="detailrow"><span>${esc(label)}</span><div class="clip">${v}</div></div>`;
const blank=t=>'<div class="empty">'+icon('layers',26)+esc(t)+'</div>';
const colors={Critical:'#f36a86',High:'#fa9762',Medium:'#eec363',Low:'#58adf5',Info:'#47d5b8',Unknown:'#8997b0',Open:'#f5ba77','In review':'#aa96ff',Resolved:'#64e7c4',Accepted:'#6eb5ff'};
const severities=Object.keys(colors).slice(0,6), statuses=Object.keys(colors).slice(6);
const pill=(v,c=colors[v]||'#9fafc6')=>`<span class="pill" style="color:${c};background:${c}17"><span class="dot"></span>${esc(v)}</span>`;
const sum=(arr,fn)=>arr.reduce((s,r)=>s+fn(r),0),done=r=>['Accepted','Resolved'].includes(r.status);
let toastTimer;
function toast(msg){const el=$('#toast');el.textContent=msg;el.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.hidden=true,4200)}
function download(name,str,mime='text/plain'){const a=document.createElement('a');a.download=name;a.href=URL.createObjectURL(new Blob([str],{type:mime}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),15000)}
const jsonOut=(name,d)=>download(name,JSON.stringify(d,null,2),'application/json');
const bytes=s=>new TextEncoder().encode(s);
async function hash(v){if(!crypto.subtle)throw Error('This browser does not support SHA-256 here. Open the local file in a current desktop browser.');return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',typeof v==='string'?bytes(v):v)),x=>x.toString(16).padStart(2,'0')).join('')}
function modal(title,body,save,fn,width=510){
 const d=$('#modal');d.innerHTML=`<div class="spread titlebar"><h2>${esc(title)}</h2>${ib('x','close','Close','','ghost')}</div><form class="col">${body}<p class="danger smalltext" id="err" role="alert" hidden></p>${save?'<div class="row foot">'+btn('Cancel','close','','ghost')+'<button class="btn primary">'+esc(save)+'</button></div>':''}</form>`;d.style.width='min(94vw,'+width+'px)';if(!d.open)d.showModal();
 const form=d.querySelector('form');form.onsubmit=async e=>{e.preventDefault();if(!fn)return;const sub=e.submitter;if(sub)sub.disabled=true;try{let result=await fn(Object.fromEntries(new FormData(form)));if(result!==false)d.close()}catch(error){$('#err').textContent=error.message;$('#err').hidden=false}finally{if(sub)sub.disabled=false}};
}
function ask(t,b,label,f){modal(t,'<p class="muted">'+esc(b)+'</p>',label,f)}
function pick(accept,cb){const p=$('#picker');p.value='';p.accept=accept;p.onchange=async()=>{if(!p.files.length)return;try{await cb(p.files[0])}catch(e){modal('Unable to open file','<p class="danger">'+esc(e.message)+'</p>'+btn('Close','close'))}};p.click()}
const nav=[['atlas','Review atlas','atlas'],['budget','Token budget','budget'],['context','Context','context'],['evidence','Evidence','evidence'],['models','Model desk','cpu'],['history','History','history'],['reports','Reports','reports'],['settings','Settings','settings']];
let S,view='atlas',sel=0,layer='Severity',zoom=1,angle=0,brush=null,chunk=0,filter='All statuses',query='',page=0,sort='path',reverse=false,cleanup=null,auto=false,dirty=false,timepoint=-1;
let files=[],filesByPath,selectedFile;
const records=()=>S.records,rec=()=>S.records[sel],wallet=()=>selectedFile.wallet;
function init(name,rows,demo=false){
 let unique=[...new Set(rows.map(r=>r.path))],base=Math.min(3000,Math.floor(162000/unique.length));
 return {version:1,name,demo,created:now(),records:rows.map((r,i)=>({...r,id:'DB-'+String(i+1).padStart(4,'0'),summary:'',notes:'',pinned:false,claims:[],annotations:[]})),
 wallets:unique.map(path=>({path,limit:base,used:0})),total:180000,reserve:18000,price:0,paintSize:4000,history:[{at:now(),text:demo?'Opened sample workspace':'Imported '+rows.length+' review records',id:''}],snapshots:[],origin:'',sourceHash:'',ledger:[]}
}
function demoProject(){
 const folders={'src/api':'gateway.ts routes.ts clients.ts middleware.ts response.ts catalog.ts events.ts','src/accounts':'profile.ts members.ts teams.ts invitations.ts groups.ts preferences.ts accounts.ts','src/billing':'pricing.ts payment.ts receipts.ts invoices.ts plans.ts discounts.ts balances.ts','src/core':'config.ts logger.ts cache.ts queue.ts metrics.ts tasks.ts workers.ts','src/ui':'App.tsx Overview.tsx Cards.tsx Chart.tsx Search.tsx Status.tsx Dialog.tsx','tests':'routing.test.ts profile.test.ts billing.test.ts tasks.test.ts ui.test.ts views.test.ts fixtures.ts'};
 const people=['A. Rivera','M. Chen','S. Kim','J. Patel'],titles=['Clarify the review decision','Confirm change ownership','Attach the latest test report','Document the release change','Update the review summary','Reconcile two reviewer notes'];
 const rows=Object.entries(folders).flatMap(([folder,names])=>names.split(' ').map(n=>folder+'/'+n)).map((path,i)=>{
 let severity=['High','Medium','Info','Low','Medium','Low','Critical','Low','Info','High','Medium','Low','Low','Info','Medium','Low','High','Info','Low','Info','Medium'][i%21];
 return {path,title:titles[i%6],severity,line:18+(i*31)%241,rule:'REV-'+(101+i%6),detail:'Review scope\n'+leaf(path)+' is listed in the June release report. '+titles[i%6]+'.\n\nReview history\nThe release team requested a second review after the documentation update.\n\nNext step\nRecord the decision, attach the supporting artifact and confirm ownership before closing this item.',owner:people[i%4],status:['In review','Resolved','Accepted','Open','Resolved','Resolved','In review','Accepted','Resolved','Open','Resolved','Resolved'][i%12],sourceId:'sample-'+i};
 });
 const s=init('meridian / web-app',rows,true);s.origin='Sample review · synthetic data';s.price=2.5;
 s.records.forEach((r,i)=>{if(i%3!==2)r.claims.push({name:'Release note '+(i+1),kind:'Note',note:'The release team has acknowledged the review request.',hash:'',size:0,at:s.created});if(i%4!==2)r.summary='Release documentation reviewed by '+r.owner+'.';if(done(r))r.notes='Decision recorded during release review.';if(i===0)r.pinned=true;s.wallets[i].limit=i?2000+((i*13)%5)*650:4800;s.wallets[i].used=Math.floor(s.wallets[i].limit*(i?0.2+((i*37)%68)/100:0.56))});
 return s;
}
function groupFiles(){
 filesByPath=new Map(S.wallets.map((w,i)=>[w.path,{id:String(i),path:w.path,wallet:w,items:[],idx:[]}]));
 S.records.forEach((r,i)=>{let f=filesByPath.get(r.path);f.items.push(r);f.idx.push(i)});
 files=[...filesByPath.values()];selectedFile=filesByPath.get(rec().path);
 files.forEach(f=>{f.severity=severities.find(k=>f.items.some(r=>r.severity===k));f.status=statuses.find(k=>f.items.some(r=>r.status===k));f.coverage=pct(f.items.filter(done).length,f.items.length);f.quality=Math.round(sum(f.items,quality)/f.items.length)});
}
function quality(r){return [r.owner,r.summary,r.notes,r.claims.length,r.claims.some(c=>c.hash)].filter(Boolean).length*20}
const allocated=()=>sum(S.wallets,w=>w.limit),used=()=>sum(S.wallets,w=>w.used),free=()=>S.total-S.reserve-allocated();
function remember(){dirty=true;if(auto){try{localStorage.setItem('daybreak.studio.v1',JSON.stringify(S));dirty=false}catch{auto=false;toast('Browser storage full or unavailable. Save a portable project.')}}}
function commit(message){S.history.unshift({at:now(),text:message,id:rec().id});S.history.length=Math.min(S.history.length,1500);remember();render();toast(message)}
function replaceProject(p,opened=false){stopReplay();replay=-1;S=p;sel=0;timepoint=-1;query='';filter='All statuses';layer='Severity';view='atlas';page=0;chunk=0;brush=null;angle=0;zoom=1;auto=false;dirty=!opened&&!p.demo;sort='path';reverse=false;render();scrollTo(0,0)}
function go(v){if(v!==view){stopReplay();replay=-1;brush=null}view=v;render();window.scrollTo(0,0)}
function choose(i,v){sel=Number(i);chunk=0;if(v)go(v);else render()}
function shell(){
 $('#rail').innerHTML=`<div class="brand"><span class="logo"><svg width="35" height="35" viewBox="0 0 36 36" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M4 21a14 14 0 0 1 28 0M2 21h32M6 26h24M11 31h14"/><path d="M10 21a8 8 0 0 1 16 0" fill="currentColor"/></svg></span><div>Daybreak<small>Review Studio</small></div></div>`+
 nav.map(([v,l,i],n)=>([0,4,7].includes(n)?'<div class="eyebrow navsection">'+(n===0?'Workspace':n===4?'Operations':'System')+'</div>':'')+`<button class="nav ${v===view?'on':''}" data-act="go" data-v="${v}">${icon(i)}${l}</button>`).join('')+
 `<button class="nav" data-act="help">${icon('help')}Quick guide</button><div class="spacer"></div><div class="railfoot"><div class="row mint smalltext"><i class="dot"></i>Offline workspace</div><p>${auto?'Browser autosave on':dirty?'Changes in memory':'Local session'}</p></div>`;
 $('#top').innerHTML=`<div class="row grow">${ib('menu','menu','Open navigation','','mobile')}<button data-act="project" class="row project">${icon('folder')}<span class="clip">${esc(S.name)}</span>${icon('down',14)}</button>${S.demo?'<span class="pill hideSmall" style="background:#282340;color:#c7b3ff">Sample</span>':''}</div><div class="row"><button class="search" data-act="search" title="Search files and commands">${icon('search',16)}<span class="grow clip" style="text-align:left">Search workspace</span><kbd>⌘ K</kbd></button>${ib('save','save','Save project')}${btn('Import report','import','upload','primary')}</div>`;
}
function render(){
 const scroll=$('.filelist')?.scrollTop||0;
 if(cleanup){cleanup();cleanup=null}$('#tip').hidden=true;groupFiles();shell();
 const pages={atlas:atlasPage,budget:budgetPage,context:contextPage,evidence:evidencePage,models:()=>side(renderModels()),history:historyPage,reports:reportsPage,settings:settingsPage};
 $('#main').innerHTML=pages[view]();if($('.filelist'))$('.filelist').scrollTop=scroll;
 if($('#terrain'))mountTerrain();if(view==='context')chunkDigest();const box=$('.filelist'),active=$('.fileitem.on');if(box&&active){const y=active.getBoundingClientRect().top-box.getBoundingClientRect().top;if(y<0||y+active.offsetHeight>box.clientHeight)box.scrollTop+=y-box.clientHeight*.42}
}


/* ===== ATLAS ===== */
function ring(p,c,text=''){
 return `<div class="ring"><svg width="57" height="57" viewBox="0 0 60 60" aria-hidden="true"><g stroke-width="5" fill="none"><circle cx="30" cy="30" r="24" stroke="#223043"/><circle cx="30" cy="30" r="24" stroke="${c}" pathLength="100" stroke-dasharray="${p} 100" stroke-linecap="${p?'round':'butt'}" transform="rotate(-90 30 30)"/></g></svg><b style="color:${c}">${text||p+'%'}</b></div>`;
}
const stat=(name,value,sub,chart='')=>`<div class="panel kpi"><div><div class="label">${name}</div><div class="big">${value}</div><small>${sub}</small></div>${chart}</div>`;
function metrics(){
 const n=records().length,d=records().filter(done).length,c=sum(records(),r=>r.claims.length),e=records().filter(r=>r.claims.length).length;
 const freq=severities.map(k=>files.filter(f=>f.severity===k).length);
 const bars='<div class="chart" title="Files grouped by reported severity">'+freq.map((v,i)=>'<i style="height:'+Math.max(2,45*v/Math.max(...freq))+'px;background:'+colorFor(severities[i])+'"></i>').join('')+'</div>';
 return '<div class="stats">'+stat('Files in report',fmt(files.length),fmt(n)+' review records',bars)+stat('Review coverage',pct(d,n)+'%',fmt(d)+' of '+fmt(n)+' closed',ring(pct(d,n),'#64e7c4',icon('check',21)))+stat('Evidence items',fmt(c),fmt(e)+' records linked',ring(pct(e,n),'#76b5fc',icon('evidence',19)))+stat('Tokens logged',compact(used())+'<span> / '+compact(S.total)+'</span>',fmt(S.total-used())+' remaining',ring(pct(used(),S.total),'#b09bff'))+'</div>';
}
const layers=['Severity','Coverage','Evidence','Budget'];
function tileInfo(f){
 let v,c,desc;const w=f.wallet;
 if(layer==='Severity'){v=[1,.76,.54,.33,.15,.08][severities.indexOf(f.severity)];c=colorFor(f.severity);desc=f.severity+' · reported severity'}
 else {let p=layer==='Coverage'?(replay>=0?pct(f.idx.filter(i=>done({status:S.snapshots[replay].status[i]})).length,f.items.length):f.coverage):layer==='Evidence'?f.quality:pct(w.used,w.limit);v=p/100;
 const from=[63,90,139],to=layer==='Budget'?[190,134,253]:layer==='Coverage'?[67,232,183]:[83,181,255];const m=(S.midpoint||50)/100,light=v<=m ? .5*v/m : .5+.5*(v-m)/(1-m);c='#'+to.map((t,i)=>Math.round(from[i]+(t-from[i])*light).toString(16).padStart(2,'0')).join('');
 desc=p+'% '+(layer==='Coverage'?'closed':layer==='Evidence'?'documented':'of allowance used')}
 return {id:f.id,label:leaf(f.path),group:dir(f.path),value:v,color:c,selected:f===selectedFile,desc}
}
function surface(){
 const sev=layer==='Severity',start=Math.floor(Number(selectedFile.id)/500)*500;
 return `<section class="panel surface"><div class="band spread"><h2 class="row tight">${icon('layers')} File terrain</h2><div class="seg">${layers.map(k=>`<button class="tab ${layer===k?'on':''}" data-act="layer" data-v="${k}">${k}</button>`).join('')}</div></div>
 ${brush!==null?`<div class="spread note" style="margin:8px 15px 0">Paint mode · Click a tile to set ${fmt(brush)} tokens ${btn('Done','endpaint','check','small')}</div>`:''}
 <div class="stage"><canvas id="terrain" aria-label="Interactive reported files. The same files are listed below."></canvas><div class="col tools">${ib('plus','zoom','Zoom in',1)}${ib('minus','zoom','Zoom out',-1)}${ib('rotate','rotate','Rotate terrain')}${ib('reset','reset','Reset view')}${ib('settings','terrainSettings','Display settings')}${ib('paint','brush','Paint token allowances','',brush===null?'':'active')}</div>
 <span class="surfaceHint">${files.length>500?'Showing files '+(start+1)+'–'+Math.min(files.length,start+500)+' · ':''}Select a tile to inspect a file</span></div>
 <div class="legend row wrap">${sev?severities.filter(k=>files.some(f=>f.severity===k)).map(k=>`<span class="row"><i style="background:${colorFor(k)}"></i>${k}</span>`).join(''):`<span>0%</span><span style="width:120px;height:7px;background:linear-gradient(90deg,#3f5a8b,${layer==='Coverage'?'#43e8b7':layer==='Budget'?'#be86fd':'#53b5ff'});border-radius:3px"></span>100%<span class="spacer"></span>${layer==='Evidence'?'Documentation completeness':layer==='Budget'?'Allowance used':'Closed records'}`}</div>${view==='atlas'&&S.snapshots.length?'<div style="padding:0 18px 10px">'+replayBar()+'</div>':''}</section>`;
}
function mountTerrain(){
 const canvas=$('#terrain'),tip=$('#tip'),start=Math.floor(+selectedFile.id/500)*500;
 cleanup=drawTerrain(canvas,files.slice(start,start+500).map(tileInfo),{angle,zoom,onPick:id=>{
 if(id==null)return;
 const f=files[+id];sel=f.idx[0];chunk=0;
 if(brush!==null){if(brush<f.wallet.used||brush>f.wallet.limit+free()){render();return toast('Outside this file’s available budget. No change made.')}f.wallet.limit=brush;commit('Set '+leaf(f.path)+' to '+fmt(brush)+' tokens')}else render()
 },onHover:(id,x,y)=>{tip.hidden=id==null;if(id==null)return;const f=files[+id],b=canvas.getBoundingClientRect();tip.innerHTML='<b>'+esc(f.path)+'</b><br>'+tileInfo(f).desc+'<br>'+fmt(f.wallet.used)+' / '+fmt(f.wallet.limit)+' tokens';tip.style.left=clamp(b.left+x+14,8,innerWidth-tip.offsetWidth-10)+'px';tip.style.top=clamp(b.top+y-68,8,innerHeight-tip.offsetHeight-10)+'px'}});
}
function inspector(){
 let f=selectedFile,w=f.wallet,r=rec();
 return `<section class="panel inspector">
 <div class="spread"><span class="eyebrow">File inspector · current</span>${ib('bookmark','pin',r.pinned?'Unpin record':'Pin record','','ghost'+(r.pinned?' mint':''))}</div>
 <div class="row"><div class="docico">${icon('file',22)}</div><div class="grow"><h2 class="clip" title="${esc(r.path)}">${esc(leaf(r.path))}</h2><div class="mono clip">${esc(dir(r.path))}</div></div></div>
 <div class="row wrap">${pill(f.severity)}${pill(r.status)}${f.items.length>1?'<small class="muted">'+f.items.length+' records</small>':''}</div>
 <hr><div class="col" style="gap:9px">${row('Record',esc(r.id))}${row('Owner',esc(r.owner||'Unassigned'))}${row('Evidence',fmt(r.claims.length)+' linked')}</div><hr>
 <div class="col tight"><div class="spread"><h4>Token allowance</h4>${ib('edit','wallet','Edit budget','','ghost')}</div>${bar(pct(w.used,w.limit),'#ad98fb')}<div class="spread muted smalltext"><span>${fmt(w.used)} used</span><span>${fmt(w.limit)} total</span></div></div>
 <div style="margin-top:auto">${btn('Open review','go','arrow','primary','context').replace('class="btn','style="width:100%;flex-direction:row-reverse" class="btn')}</div></section>`;
}
function atlasPage(){return head('Review atlas','Explore reported severity, review coverage and file allowances.',btn('Snapshot','snapshot','plus')+btn('Export','go','download','','reports'))+metrics()+'<div class="split mt">'+surface()+inspector()+'</div>'+fileTable()}
function tableBody(){
 let a=files.filter(f=>(filter==='All statuses'||f.items.some(r=>r.status===filter))&&f.path.toLowerCase().includes(query.toLowerCase()));
 const val=f=>sort==='path'?f.path:sort==='severity'?severities.indexOf(f.severity):sort==='coverage'?f.coverage:f.wallet.used;
 a.sort((a,b)=>(reverse?-1:1)*(sort==='path'?val(a).localeCompare(val(b)):val(a)-val(b)));
 page=clamp(page,0,Math.max(0,Math.ceil(a.length/10)-1));
 const th=(name,k)=>`<th><button data-act="sort" data-v="${k}">${name} ${sort===k?icon(reverse?'up':'down',13):''}</button></th>`;
 return `<div class="tablewrap"><table><thead><tr>${th('File','path')}${th('Severity','severity')}<th>Records</th>${th('Coverage','coverage')}${th('Tokens used','used')}<th>Allowance</th><th></th></tr></thead><tbody>${a.slice(page*10,page*10+10).map(f=>`<tr tabindex="0" class="${f===selectedFile?'active':''}" data-act="file" data-v="${f.idx[0]}"><td><div class="row" title="${esc(f.path)}">${icon('file',16)}<span class="clip">${esc(f.path)}</span></div></td><td>${pill(f.severity)}</td><td>${f.items.length}</td><td><div class="row"><div style="width:60px">${bar(f.coverage)}</div>${f.coverage}%</div></td><td>${fmt(f.wallet.used)}</td><td>${fmt(f.wallet.limit)}</td><td>${ib(view==='atlas'?'next':'edit',view==='atlas'?'open':'wallet','Open '+f.path,f.idx[0],'ghost')}</td></tr>`).join('')}</tbody></table></div>${!a.length?blank('No files match these filters.'):''}<div class="spread pagefoot"><span>${a.length?page*10+1:0}–${Math.min(a.length,page*10+10)} of ${fmt(a.length)} files</span><div class="row">${ib('prev','page','Previous page',-1).replace('<button',page?'<button':'<button disabled')}${ib('next','page','Next page',1).replace('<button',(page+1)*10<a.length?'<button':'<button disabled')}</div></div>`;
}
function fileTable(){return `<section class="panel mt"><div class="spread toolbar"><div class="row"><h2>File index</h2><span class="pill">${fmt(files.length)}</span></div><div class="row"><input type="search" id="filterText" placeholder="Filter files…" value="${esc(query)}" aria-label="Filter files" style="width:155px;font-size:12px"><select id="statusFilter" style="font-size:12px" aria-label="Filter status">${opt(['All statuses',...statuses],filter)}</select></div></div><div id="tableBody">${tableBody()}</div></section>`}
function budgetPage(){
 const w=wallet(),left=free(),u=used(),a=allocated();
 return head('Token budget','Plan documentation allowances per file. Usage is entered manually.',btn('Set budget','limits','settings')+btn('Paint files','brush','paint','primary'))+
 `<div class="stats">${stat('Project limit',compact(S.total),fmt(S.reserve)+' reserved')}${stat('Allocated',compact(a),fmt(left)+' unallocated',ring(pct(a,S.total),'#64e7c4'))}${stat('Logged',compact(u),fmt(a-u)+' available in files',ring(pct(u,a),'#b19bff'))}${stat('Est. cost',S.price?'$'+(u*S.price/1e6).toFixed(2):'—',S.price?'$'+S.price+' / 1M tokens':'Set a blended rate')}</div>
 <div class="split mt">${surface()}<div class="panel pad col"><span class="eyebrow">File allowance</span><h2 class="break">${esc(leaf(w.path))}</h2><div class="muted mono break">${esc(dir(w.path))}</div>
 ${row('Used',fmt(w.used))}${bar(pct(w.used,w.limit),'#af98fa')}${row('Limit',fmt(w.limit))}${row('Remaining',fmt(w.limit-w.used))}
 ${w.limit&&w.used*100/w.limit>=(S.warning||85)?'<div class="note">This file has reached its token warning threshold.</div>':''}${btn('Adjust allowance','wallet','edit')}${btn('Set folder limits','batch','folder')}${btn('Log usage','log','plus','primary')}</div></div>
 <div class="panel pad mt col"><div class="spread wrap"><h2>Project allocation</h2><div class="row wrap">${btn('Release unused','release','rotate','small')}${btn('Distribute pool','distribute','layers','small')}</div></div>
 <div class="track" style="height:14px">${[u,a-u,left,S.reserve].map((x,i)=>'<i style="width:'+x/S.total*100+'%;background:'+['#ae98fa','#54d9b7','#466489','#e6b773'][i]+';border-radius:0"></i>').join('')}</div>
 <div class="spread wrap smalltext muted"><span>Logged · ${fmt(u)}</span><span>Available in files · ${fmt(a-u)}</span><span>Pool · ${fmt(left)}</span><span>Reserve · ${fmt(S.reserve)}</span></div></div>
 ${fileTable()}<div class="panel pad col mt"><h2>Usage ledger</h2>${S.ledger.slice(0,40).map(x=>`<div class="spread"><div class="clip">${esc(x.path)}<p class="muted smalltext">${esc(x.memo)} · ${date(x.at)}</p></div><b>${fmt(x.n)}</b></div>`).join('')||'<p class="muted">No new entries. Opening balances are included in project totals.</p>'}</div>`;
}
function walletDialog(){
 const w=wallet(),max=w.limit+free();
 modal('File allowance',`<p class="mono break">${esc(w.path)}</p><label>Allocated tokens<input id="num" type="number" name="limit" min="${w.used}" max="${max}" value="${w.limit}" required></label><input aria-label="Adjust allowance" id="slider" type="range" min="${w.used}" max="${max}" value="${w.limit}"><div class="spread muted smalltext"><span>${fmt(w.used)} used</span><span>${fmt(max)} maximum</span></div>`,'Save allowance',d=>{w.limit=+d.limit;commit('Updated file allowance')});
 $('#slider').oninput=e=>$('#num').value=e.target.value;$('#num').oninput=e=>$('#slider').value=e.target.value
}
function budgetAction(a){
 if(a==='wallet')return walletDialog();
 if(a==='limits')modal('Project limits',`<label>Project tokens<input name="total" type="number" required min="1" max="1000000000" value="${S.total}"></label><label>Reserve<input name="reserve" type="number" required min="0" value="${S.reserve}"></label><label>Blended price in USD per million tokens<input name="price" type="number" step="0.0001" min="0" max="100000" required value="${S.price}"></label><p class="muted" id="projection"></p><small class="muted">Existing allowances total ${fmt(allocated())} tokens. Release unused allowances to reduce the project limit.</small>`,'Apply limits',d=>{if(+d.reserve+allocated()>+d.total)throw Error('The reserve and allocations exceed the project limit.');S.total=+d.total;S.reserve=+d.reserve;S.price=+d.price;commit('Updated project limits')});
 if(a==='limits'){const f=$('#modal form');f.oninput=()=>$('#projection').textContent='Estimated cost at full use · $'+(f.elements.total.value*f.elements.price.value/1e6).toFixed(2);f.oninput()}
 if(a==='log'){let w=wallet();if(w.limit<=w.used)return toast('Increase the file allowance first.');modal('Log token usage',`<p class="mono break">${esc(w.path)}</p><label>Tokens used · ${fmt(w.limit-w.used)} available<input type="number" min="1" max="${w.limit-w.used}" name="n" required></label><label>Activity<input name="memo" maxlength="140" placeholder="Documentation review" required></label>`,'Record usage',d=>{w.used+=+d.n;S.ledger.unshift({path:w.path,n:+d.n,memo:d.memo,at:now()});commit('Logged '+fmt(d.n)+' tokens')})}
 if(a==='brush')modal('Paint token allowances',`<p class="muted">Each tile you click will receive this exact allowance. The project reserve and tokens already used are protected.</p><label>Tokens per file<input type="number" min="0" max="${S.total}" required name="size" value="${Math.min(S.total,S.paintSize)}"></label>`,'Start painting',d=>{stopReplay();replay=-1;brush=S.paintSize=+d.size;layer='Budget';view='budget';go('budget')});
 if(a==='release')ask('Release unused tokens?','All file allowances will be reduced to their recorded usage. Unspent tokens will return to the pool.','Release',()=>{S.wallets.forEach(w=>w.limit=w.used);commit('Released unused allowances')});
 if(a==='distribute'&&!free())return toast('The pool is empty. Release unused tokens or increase the project limit.');
 if(a==='distribute')ask('Distribute the pool?','Split '+fmt(free())+' unallocated tokens equally across '+files.length+' files. The reserve stays untouched.','Distribute',()=>{let n=free();S.wallets.forEach((w,i)=>w.limit+=Math.floor(n/files.length)+(i<n%files.length?1:0));commit('Distributed unallocated tokens')});
}


/* ===== MODELS ===== */
// Offline review board. Provider names label manually supplied notes only.
;(() => {
  const names = ["Local Codex", "Muse Glimmer", "OpenAI"];
  const colors = ["#68dec2", "#b9a2ff", "#7fbbff"];
  const verdicts = ["Pending", "Clear", "Revise", "Incomplete"];
  const drafts = new WeakMap(), plans = new WeakMap();
  const str = (s, n) => typeof s === "string" ? s.slice(0, n) : "";
  const normal = (n, min, max, fallback) =>
    Number.isFinite(n) && n >= min && n <= max ? Math.round(n * 100) / 100 : fallback;
  const current = () => document.querySelector(".models");
  const field = name => current().querySelector('[data-mfield="' + name + '"]');
  const value = name => field(name).value;
  function notes(r) {
    return names.map((_, i) => {
      const v = Array.isArray(r.reviews) ? r.reviews[i] : null;
      return {
        note: str(v?.note, 8000),
        verdict: verdicts.includes(v?.verdict) ? v.verdict : "Pending"
      };
    });
  }
  function readNotes(){
    return names.map((_, i) => ({
      note: value("note" + i).slice(0, 8000),
      verdict: verdicts.includes(value("verdict" + i)) ? value("verdict" + i) : "Pending"
    }));
  }
  function planner() {
    const p = S.planner || {};
    const capacity = normal(p.capacity, 0.01, 2048, 24);
    const reserve = normal(p.reserve, 0, capacity, Math.min(2,capacity));
    const jobs = (Array.isArray(p.jobs) ? p.jobs.slice(0,100) : [])
      .filter(j => j && typeof j.label === "string" && j.label.trim() &&
        Number.isFinite(j.vram) && j.vram >= 0.01 && j.vram <= 2048)
      .map(j => ({label:j.label.slice(0,80), vram:normal(j.vram, 0.01, 2048, 1), paused:j.paused === true}));
    return {capacity, reserve, jobs};
  }
  function consensus(list) {
    const cast = list.filter(o => o.verdict !== 'Pending');
    const conflict = new Set(cast.map(o => o.verdict)).size > 1;
    const label = conflict ? "Verdicts differ" : cast.length < 2 ? cast.length === 0 ?
      "Awaiting reviews" : "1 verdict" : cast.length + " agree";
    return '<span class="mpin" style="color:' + (conflict ? '#ffc174' : cast.length < 2 ? '#9caec6' : colors[0]) +
      '"><i></i>' + label + '</span>';
  }
  function updateBoard() {
    const r = rec();
    if (!r || !current()) return;
    const draft = readNotes();
    const dirty = JSON.stringify(draft) !== JSON.stringify(notes(r));
    if (dirty) drafts.set(r, draft);
    else drafts.delete(r);
    field("badge").innerHTML = consensus(draft);
    field("save").disabled = !dirty;
    field("draft").textContent = dirty ? "Unsaved changes" : "";
    draft.forEach((x, i) => {
      const tick = field("ok" + i);
      tick.disabled = dirty || !x.note.trim();
      if (tick.disabled) tick.checked = false;
    });
    field("export").disabled = dirty || !names.some((_,i) => field("ok"+i).checked);
  }
  function board(r) {
    if (!r) return '<section class="panel mbox muted">Select an imported record to compare notes.</section>';
    const list = drafts.get(r) || notes(r), dirty = drafts.has(r);
    return '<section class="mbox panel">' +
      '<div class="spread mtitle"><div style="min-width:0"><h3>Documentation review</h3>' +
      '<div class="mpath muted">' + esc(str(r.path,1000)) + '</div></div>' +
      '<div data-mfield="badge">' + consensus(list) + '</div></div>' +
      '<div class="mcards">' + list.map((x,i) => `
        <section class="mcard" style="--mc:${colors[i]}">
          <div class="row"><span class="mavatar">${['LC','MG','OA'][i]}</span><b>${names[i]}</b></div>
          <button class="btn small" data-act="readModel" data-v="${i}">Import text note</button>
          <label><span>Reviewer notes</span>
            <textarea data-mfield="note${i}" rows="5" maxlength="8000" placeholder="Paste or write a review…" spellcheck="false">${esc(x.note)}</textarea>
          </label>
          <label><span>Verdict</span>
            <select data-mfield="verdict${i}">${verdicts.map(v => '<option' + (x.verdict === v ? ' selected' : '') + '>' + v + '</option>').join('')}</select>
          </label>
          <label class="mcheck"><input data-mfield="ok${i}" type="checkbox" ${dirty || !x.note.trim() ? 'disabled' : ''}> Approve for export</label>
        </section>`).join("") + `</div>
        <div class="spread mbuttons">
          <div class="row">
            <button class="btn primary small" data-mfield="save" data-model="save" ${dirty?'':'disabled'}>${icon("check")} Save reviews</button>
            <small class="muted" data-mfield="draft">${dirty?'Unsaved changes':''}</small>
          </div>
          <button class="btn small" data-mfield="export" data-model="export" disabled>${icon("download")} Export approved notes</button>
        </div>
        <p class="muted mhelp">Save the reviews, then approve individual notes for a local text file. The export omits report contents and file paths.</p>
      </section>`;
  }
  function planForm() {
    const p = planner(), d = plans.get(S) || {};
    const active = p.jobs.filter(j => !j.paused);
    const peak = Math.max(0, ...active.map(j => j.vram));
    const limit = Math.round((p.capacity - p.reserve) * 100) / 100;
    const over = active.filter(j => j.vram > limit).length;
    const tint = over ? "#ffad83" : "#64e7c4";
    const btn = (i,a,ic,n,disabled=false) => `<button class="btn small micon" title="${n}" aria-label="${n}" data-model="${a}" data-index="${i}" ${disabled?'disabled':''}>${icon(ic)}</button>`;
    const input = (f, label, num, min) => `<label><span>${label} · GiB</span>
      <input type="number" min="${min}" max="2048" step="0.01" data-mfield="${f}" value="${esc(String(d[f] ?? num))}"></label>`;
    return `<section class="panel mbox">
      <div class="spread mtitle"><h3 class="row">${icon("cpu")} GPU planner</h3>
        <span class="mpin" style="color:#a7b8ce"><i></i>Manual plan</span></div>
      <p class="mhelp muted">Plan one documentation job at a time. No device is connected and no jobs run here.</p>
      <div class="mlimits">
        <div class="mform">${input("capacity","Capacity",p.capacity,0.01)}${input("reserve","Reserve",p.reserve,0)}
          <button class="btn small" data-model="limits">Set limits</button>
        </div>
        <div class="mchart">
          <div class="spread"><b style="color:${tint}">${peak} GiB peak</b><span class="muted">${limit} GiB available</span></div>
          <div class="mmeter" role="img" aria-label="${p.reserve} GiB reserved and ${peak} GiB planned on ${p.capacity} GiB">
            <i style="width:${100*p.reserve/p.capacity}%;background:#a895ee"></i>
            <i style="width:${100*Math.min(peak,limit)/p.capacity}%;background:${tint}"></i></div>
          <div class="spread muted"><small>${p.reserve} GiB reserved</small><small>${over ? over+' over limit' : active.length+' planned'}</small></div>
        </div>
      </div>
      <div class="mform mnew">
        <label><span>Documentation job</span><input data-mfield="job" maxlength="80" placeholder="e.g. Release notes" value="${esc(d.job || '')}"></label>
        ${input("vram","Job estimate",Math.max(0.01,Math.min(16,limit)),0.01)}
        <button class="btn small" data-model="queue">${icon("plus")} Add job</button>
      </div>
      <div class="mqueue">${p.jobs.map((j,i) => `
        <div class="mjob">
          <span class="muted">${String(i+1).padStart(2,"0")}</span>
          <b>${esc(j.label)}</b><span>${j.vram} GiB</span>
          <span style="color:${j.paused?'#a4b2c7':j.vram>limit?'#ffad83':'#64e7c4'}">${j.paused?'On hold': j.vram>limit?'Over limit':'Fits'}</span>
          <div class="row">
            ${btn(i,"up","up","Move up",i===0)}${btn(i,"down","down","Move down",i===p.jobs.length-1)}
            ${btn(i,"hold",j.paused?"play":"pause",j.paused?"Resume":"Pause")}${btn(i,"remove","x","Remove job")}
          </div>
        </div>`).join("") || '<div class="mhelp muted">The queue is empty. Add an estimate to check available memory.</div>'}
      </div>
    </section>`;
  }
  const style = `<style>
    .models {min-width:0;container-type:inline-size}
    .models .mbox {padding:20px;margin-bottom:16px;min-width:0}
    .models .mtitle {gap:12px;flex-wrap:wrap}
    .models .mbox h3 {font-size:16px;letter-spacing:-.35px;margin:0}
    .models .mpath {font:12px/1.5 ui-monospace,monospace;margin-top:5px;overflow-wrap:anywhere}
    .models .mpin {display:inline-flex;gap:7px;align-items:center;background:#ffffff07;border:1px solid #ffffff0d;border-radius:16px;padding:6px 10px;font-size:12px;font-weight:550;white-space:nowrap}
    .models .mpin i {width:6px;height:6px;border-radius:50%;background:currentColor}
    .models .mcards {display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:16px 0}
    .models .mcard {border-radius:12px;border:1px solid #253043;min-width:0;padding:14px;background:linear-gradient(160deg,color-mix(in srgb,var(--mc) 6%,#0e1520),#0c131d 55%)}
    .models .mavatar {display:grid;place-items:center;font-size:12px;font-weight:700;width:32px;height:32px;border-radius:10px;color:var(--mc);background:color-mix(in srgb,var(--mc) 11%,transparent)}
    .models .mbox label {display:block;min-width:0;font-size:12px;text-transform:none;letter-spacing:0}
    .models .mbox label>span {display:block;color:#a6b5c8;font-weight:500;margin:0 0 6px}
    .models .mcard label {margin:14px 0 0}
    .models .mbox input:not([type=checkbox]),.models .mbox select,.models .mbox textarea {display:block;background:#0a101a;color:#e2e8f0;width:100%;padding:8px 10px;box-sizing:border-box;border:1px solid #293648;border-radius:8px;font:inherit;font-size:13px;min-width:0;height:36px}
    .models .mbox textarea {resize:vertical;height:110px;min-height:76px;line-height:1.5}
    .models .mbox textarea:focus,.models .mbox select:focus,.models .mbox input:focus {outline:1px solid #64e7c4}
    .models label.mcheck {display:flex;align-items:center;gap:8px;cursor:pointer;color:#b1bece}
    .models label.mcheck:has(input:disabled){color:#8593a8}
    .models .mcheck input {height:15px;width:15px;accent-color:var(--mc);margin:0}
    .models .mhelp {margin:10px 0 0;font-size:12px;line-height:1.6}
    .models .mbuttons,.models .mbuttons>.row {flex-wrap:wrap;gap:8px}
    .models .mlimits {display:grid;grid-template-columns:1.2fr 1fr;align-items:center;gap:26px;margin:16px 0}
    .models .mform {display:grid;align-items:end;gap:10px;grid-template-columns:minmax(0,1fr) minmax(0,1fr) auto}
    .models .mform button {height:36px}
    .models .mchart {font-size:12px}
    .models .mchart small {font-size:11px}
    .models .mmeter {display:flex;height:7px;background:#263043;border-radius:4px;margin:9px 0;overflow:hidden}
    .models .mnew {grid-template-columns:minmax(0,1fr) 148px auto;padding-top:16px;border-top:1px solid #263041}
    .models .mqueue {max-height:300px;overflow:auto;margin-top:12px}
    .models .mjob {display:grid;grid-template-columns:22px minmax(0,1fr) 80px 78px auto;align-items:center;font-size:13px;gap:10px;padding:8px 0;border-top:1px solid #232d3b}
    .models .mjob b {overflow-wrap:anywhere}
    .models .mjob .row {gap:5px}
    .models button.micon {width:28px;height:28px;min-height:0;justify-content:center;padding:0}
    .models .micon svg {width:15px;height:15px}
    .models button:disabled {opacity:.48;cursor:default}
    @container (max-width:690px) {
      .models .mcards,.models .mlimits {grid-template-columns:1fr}
      .models .mlimits {gap:14px}
      .models .mbox {padding:14px}
    }
    @container (max-width:520px) {
      .models .mform {grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
      .models .mform button {grid-column:span 2;justify-content:center}
      .models .mjob {grid-template-columns:18px minmax(0,1fr) auto}
      .models .mjob .row {grid-column:2/-1;grid-row:2}
      .models .mjob>span:nth-of-type(3) {grid-column:3;grid-row:2}
    }
  </style>`;
  function capturePlan(){
    const d = {};
    for(const key of ["capacity","reserve","job","vram"]) d[key] = value(key);
    plans.set(S,d);
    return d;
  }
  window.renderModels = () => '<div class="models">' + style +
    head("Model desk","Compare notes from your own sessions. All inputs stay local.") +
    board(rec()) + planForm() + '</div>';
  if(typeof document !== 'undefined') {
    document.addEventListener("input", e => {
      if (!e.target.closest(".models [data-mfield]")) return;
      if (/^(note|verdict|ok)/.test(e.target.dataset.mfield)) updateBoard();
      else capturePlan();
    });
  }
  window.modelAction = (action, element) => {
    if (!current() || element?.disabled) return;
    const r = rec();
    if(action === "save" && r) {
      r.reviews = readNotes();
      drafts.delete(r);
      commit("Saved documentation reviews");
      return;
    }
    if(action === "export" && r) {
      updateBoard();
      if (field("export").disabled) return toast("Save and approve at least one note.");
      const selected = notes(r).map((x,i) => field("ok"+i).checked ?
        [names[i]+" · "+x.verdict, x.note].join("\n") : "").filter(Boolean);
      if (selected.length) download("approved-reviews.txt", selected.join("\n\n")+"\n","text/plain");
      return;
    }
    const d = capturePlan(), p = planner();
    let message = "";
    if (action === "limits") {
      const c = +d.capacity, v = +d.reserve;
      if (!field("capacity").checkValidity() || !field("reserve").checkValidity() ||
          !d.reserve || !(c > 0) || v > c) return toast("Set a positive capacity and a reserve between zero and capacity.");
      p.capacity = c;
      p.reserve = v;
      message = "Updated GPU planning limits";
    } else if(action === "queue") {
      if (!d.job.trim()) return toast("Name the documentation job.");
      if (p.jobs.length >= 100) return toast("The queue can hold up to 100 jobs.");
      if (!field("vram").checkValidity() || !(+d.vram > 0)) return toast("Enter a job estimate from 0.01 to 2048 GiB.");
      p.jobs.push({label:d.job.trim().slice(0,80),vram:+d.vram,paused:false});
      d.job = "";
      message = "Added a documentation job";
    } else {
      const i = Number(element.dataset.index);
      if (!Number.isInteger(i) || i < 0 || i >= p.jobs.length) return;
      if(action === "hold") {
        p.jobs[i].paused = !p.jobs[i].paused;
        message = p.jobs[i].paused ? "Paused a planned job" : "Resumed a planned job";
      } else if (action === "remove") {
        p.jobs.splice(i,1);
        message = "Removed a planned job";
      } else if(action === "up" || action === "down") {
        const j = i + (action === "up" ? -1 : 1);
        if (!p.jobs[j]) return;
        [p.jobs[i],p.jobs[j]] = [p.jobs[j],p.jobs[i]];
        message = "Reordered documentation jobs";
      } else return;
    }
    S.planner = p;
    commit(message);
  };
})();


/* ===== REVIEW ===== */
function side(content){
 const start=Math.max(0,Math.min(records().length-120,sel-50));
 return `<div class="layout"><div class="panel sticky"><div class="toolbar spread"><b>Records · ${fmt(records().length)}</b>${ib('search','search','Find record')}</div><div class="filelist">${records().slice(start,start+120).map((r,i)=>`<button title="${esc(r.path)}" class="fileitem ${sel===i+start?'on':''}" data-act="record" data-v="${i+start}"><div class="row tight"><span class="dot" style="color:${colors[r.severity]}"></span><span class="clip">${esc(leaf(r.path))}</span>${r.pinned?icon('bookmark',13):''}</div><small class="clip">${r.id} · ${esc(r.status)}</small></button>`).join('')}</div><div class="pagefoot spread">${ib('prev','adjacent','Previous record',-1)}${sel+1} / ${records().length}${ib('next','adjacent','Next record',1)}</div></div><div style="min-width:0">${content}</div></div>`
}
const cachedParts=new WeakMap();
function parts(r){
 if(cachedParts.has(r))return cachedParts.get(r);
 let text=r.detail||r.title,out=[],at=0;
 while(at<text.length){
 let end=Math.min(text.length,at+1800);
 if(end<text.length){
 const block=text.slice(at,end),stop=Math.max(block.lastIndexOf('\n\n'),block.lastIndexOf('\n#'));
 if(stop>=500)end=at+stop+1;else if(block.lastIndexOf(' ')>1000)end=at+block.lastIndexOf(' ')+1;
 if(/[\uD800-\uDBFF]/.test(text.charAt(end-1)))end--;
 }out.push(text.slice(at,end));at=end;
 }
 if(out.length===1&&text.length>175){let split=text.split(/\n\n(?=\S)/);if(split.length<=12)out=split}
 if(!out.length)out=[''];cachedParts.set(r,out);return out
}
function cite(r,i){return r.id+'·'+String(i+1).padStart(2,'0')}
function links(text){
 return esc(text).replace(/DB-(\d{4})·(\d{2,6})/g,(s,a,b)=>{const i=Number(a)-1,j=Number(b)-1;return records()[i]&&j>=0&&j<parts(records()[i]).length?`<button class="mint mono" data-act="citation" data-v="${i},${j}">${s}</button>`:s})
}
async function chunkDigest(){
 const el=$('#chunkHash');if(!el)return;
 try{const digest=await hash(parts(rec())[chunk]);el.textContent=digest.slice(0,16)+'…';el.title=digest}catch{el.textContent='Unavailable'}
}
function contextPage(){
 let r=rec(),chunks=parts(r);chunk=clamp(chunk,0,chunks.length-1);let text=chunks[chunk],offset=Math.max(0,Math.min(chunks.length-50,chunk-20));
 let legend=`<div class="spread wrap"><div class="row wrap">${pill(r.severity)}${pill(r.status)}<span class="mono muted">${r.id}</span></div>${ib('bookmark','pin',r.pinned?'Unpin':'Pin','',r.pinned?'mint':'')}</div>`;
 return side(head('Review context','Read the report and document a decision.',btn('Compare','compare','layers')+btn('Edit review','edit','edit','primary'))+
 `<div class="panel pad col">${legend}<div><h2 class="break">${esc(r.title)}</h2><p class="mt mono muted break">${esc(r.path)}${r.line?' · Line '+r.line:''} ${r.rule?' · '+esc(r.rule):''}</p></div><hr>
 <div class="spread wrap"><h3>Report section ${chunk+1} of ${chunks.length}</h3><div class="row tight">${ib('prev','part','Previous section',-1)}${ib('next','part','Next section',1)}</div></div>
 <div class="row" style="gap:3px">${chunks.slice(offset,offset+50).map((p,i)=>`<button data-act="partGo" data-v="${offset+i}" title="Section ${offset+i+1} · ${p.length} characters" aria-label="Section ${offset+i+1}" style="border-radius:4px;flex:1;background:${offset+i===chunk?'#64e7c4':r.annotations.some(t=>t.chunk===offset+i)?'#a793fc':'#2a3d53'};height:9px"></button>`).join('')}</div>
 <div class="pre sub" style="max-height:440px;overflow:auto">${esc(text)}</div>
 <div class="spread wrap smalltext muted"><span>~${fmt(Math.ceil(text.length/4))} tokens · estimate</span><span class="mono">SHA-256 · <span id="chunkHash">…</span></span></div>
 <div class="spread wrap"><div class="row tight"><code class="mint">${cite(r,chunk)}</code>${btn('View citation','cite','','small ghost')}</div>${btn('Annotate','annotate','plus','small')}</div>
 ${r.annotations.filter(a=>a.chunk===chunk).map(a=>`<div class="sub"><small class="muted">${date(a.at)}</small><div class="pre">${links(a.note)}</div></div>`).join('')}</div>
 <div class="panel pad mt col"><div class="spread wrap"><h2>Review decision</h2><small class="muted break">Owner · ${esc(r.owner||'Unassigned')}</small></div>
 <h4 class="muted">Summary</h4><div class="pre">${links(r.summary||'No summary yet.')}</div><h4 class="muted">Decision and next steps</h4><div class="pre">${links(r.notes||'No decision recorded.')}</div>
 <div class="row wrap">${btn('Evidence · '+r.claims.length,'go','evidence','','evidence')}${btn('Model desk','go','cpu','','models')}${btn('Budget','wallet','budget')}</div></div>`);
}
function editRecord(){
 let r=rec();modal('Edit review',`<p class="mono break">${esc(r.path)} · ${r.id}</p><div class="pair"><label>Owner<input name="owner" maxlength="200" value="${esc(r.owner)}"></label><label>Status<select name="status">${opt(statuses,r.status)}</select></label></div>
 <label>Summary<textarea name="summary" maxlength="10000">${esc(r.summary)}</textarea></label>
 <label>Decision and next steps<textarea name="notes" maxlength="20000">${esc(r.notes)}</textarea></label>
 <small class="muted">Link any section by its citation, such as ${cite(r,chunk)}. Closing a record requires a decision.</small>`,'Save review',d=>{
 if(done(d)&&!d.notes.trim())throw Error('Explain the review decision to close this record.');
 const old=r.status;Object.assign(r,d);commit(old===r.status?'Review updated':old+' → '+r.status)
 },590);
}
const kinds=['Note','Review','Test result','Screenshot','Change record','Other'];
function graph(r){
 const nodes=[r.id,...r.claims.slice(0,6).map(c=>c.name)];if(nodes.length<2)return blank('Attach an artifact or add a note to build the evidence graph.');
 const h=Math.max(130,(nodes.length-1)*45+10);
 return `<svg role="img" aria-label="Links from record to evidence items" width="100%" viewBox="0 0 530 ${h}">${nodes.slice(1).map((x,i)=>{let y=h/(nodes.length-1)*(i+.5);return `<path d="M153 ${h/2} C220 ${h/2},200 ${y},268 ${y}" stroke="#4e798d" stroke-width="1.5" fill="none"/><rect x="264" y="${y-15}" rx="8" width="262" height="30" fill="#192838" stroke="#2b455c"/><text x="278" y="${y+5}" font-size="13" fill="#cbd8ef">${esc(x.slice(0,26)+(x.length>26?'…':''))}</text>`}).join('')}<rect x="3" y="${h/2-22}" rx="10" width="150" height="44" fill="#163733" stroke="#2e7468"/><text x="78" y="${h/2+5}" fill="#64e7c4" font-size="15" text-anchor="middle">${r.id}</text></svg>`;
}
function evidencePage(){
 const r=rec(),q=quality(r),list=r.claims;
 return side(head('Evidence','Link existing notes, test reports and supporting artifacts.',btn('Capture','capture','plus','primary'))+
 `<div class="panel pad col"><div class="spread wrap"><div><h2 class="break">${esc(leaf(r.path))}</h2><p class="muted mono break">${r.id} · ${esc(r.title)}</p></div>${btn('Open review','go','context','small','context')}</div><hr>
 <div class="pair" style="align-items:center"><div>${graph(r)}${list.length>6?'<small class="muted">First six links shown</small>':''}</div><div class="sub col"><div class="spread"><h3>Documentation</h3>${ring(q,'#70b5ff')}</div>${radar(r)}
 ${['Owner assigned','Summary written','Decision recorded','Evidence linked','File hash captured'].map((x,i)=>`<div class="row smalltext ${[r.owner,r.summary,r.notes,r.claims.length,r.claims.some(c=>c.hash)][i]?'mint':'muted'}">${icon([r.owner,r.summary,r.notes,r.claims.length,r.claims.some(c=>c.hash)][i]?'check':'minus',15)}${x}</div>`).join('')}</div></div></div>
 <div class="spread mt mb wrap"><h2>Evidence cards · ${list.length}</h2>${btn('Receipts','receipts','download','small')}</div><div class="col">${list.map((c,i)=>`<article class="panel pad col"><div class="spread wrap"><div class="row"><span class="pill">${esc(c.kind)}</span><small class="muted">${date(c.at)}</small></div>${c.hash?btn('Check file','verify','shield','small',i):''}</div><h3 class="break">${esc(c.name)}</h3>${c.note?'<div class="pre">'+links(c.note)+'</div>':''}${c.hash?`<div class="sub mono break"><div class="muted">SHA-256 · ${fmt(c.size)} bytes</div>${esc(c.hash)}</div>`:''}</article>`).join('')||blank('No evidence has been linked to this record.')}</div>`);
}
async function fingerprint(file){
 if(file.size>128*1024*1024)throw Error('Choose a file up to 128 MiB.');
 return hash(await file.arrayBuffer())
}
function capture(){
 const r=rec();
 modal('Capture evidence',`<p class="muted">Files stay on your device. The project keeps the name, size, SHA-256 digest and your note. Keep the original separately.</p>
 <label>Type<select name="kind">${opt(kinds,'Note')}</select></label>
 <label>Artifact (optional)<input type="file" name="artifact"></label>
 <label>Title for a note<input name="name" maxlength="140" placeholder="Use file name if attached"></label>
 <label>Notes<textarea name="note" maxlength="12000" placeholder="Describe what the evidence documents…"></textarea></label>`,'Capture',async d=>{
 let f=d.artifact.name?d.artifact:null;
 if(!f&&!d.note.trim())throw Error('Choose a file or enter a note.');
 let c={kind:d.kind,name:f?.name||d.name.trim()||'Review note',note:d.note,hash:f?await fingerprint(f):'',size:f?.size||0,at:now()};
 if(f&&r.claims.some(x=>x.hash===c.hash))throw Error('This file is already linked to the record.');
 if(f&&d.name.trim())c.note=d.name+'\n'+c.note;
 r.claims.unshift(c);commit('Captured '+d.kind.toLowerCase())
 })
}
function verify(c){pick('',async file=>{
 const actual=await fingerprint(file),ok=actual===c.hash;
 modal(ok?'File matches the receipt':'File differs from the receipt',`<div class="note break">${esc(file.name)} · ${fmt(file.size)} bytes</div><p class="mono break">Expected · ${esc(c.hash)}</p><p class="mono break">Selected · ${actual}</p><p class="muted">A match only confirms byte consistency with this receipt. Keep a trusted copy separately.</p>`+btn('Done','close'))
})}
function receipts(){
 jsonOut('daybreak-receipts.json',{schema:'daybreak.report.receipts.v1',source:S.sourceHash,files:records().flatMap(r=>r.claims.filter(c=>c.hash).map(c=>({id:r.id,kind:c.kind,bytes:c.size,sha256:c.hash,captured:c.at})))})
}


/* ===== STORAGE ===== */
const KEY='daybreak.studio.v1';
function snapshotData(){return {at:now(),status:records().map(r=>r.status),evidence:records().map(r=>r.claims.length),usage:S.wallets.map(w=>w.used)}}
function takeSnapshot(){
 if(S.snapshots.length>=100)return toast('This project holds up to 100 snapshots. Save the project before starting another.');
 modal('Create a snapshot','<p class="muted">Compare status, evidence counts and logged usage over time. Save a full project separately to restore your notes and settings.</p><label>Milestone or commit reference<input name="name" maxlength="90" required value="Review '+(S.snapshots.length+1)+'"></label>','Capture snapshot',async d=>{
 let v={name:d.name,...snapshotData()};v.digest=await hash(JSON.stringify(v));S.snapshots.push(v);timepoint=-1;commit('Captured '+d.name)
 })
}
function historyPage(){
 const snap=S.snapshots,ix=timepoint<0?snap.length-1:timepoint,x=snap[ix],changes=x?records().map((r,i)=>({r,i})).filter(({r,i})=>r.status!==x.status[i]||r.claims.length!==x.evidence[i]):[];
 return head('Review history','Compare saved milestones with the current project.',btn('Snapshot','snapshot','plus','primary'))+
 `<div class="panel pad col"><div class="spread wrap"><h2>Milestones</h2><span class="pill">${snap.length} / 100</span></div>
 ${x?`<div class="row">${ib('prev','time','Previous milestone',-1)}<input type="range" aria-label="Milestone" min="0" max="${snap.length-1}" value="${ix}" id="time">${ib('next','time','Next milestone',1)}</div>
 <div class="spread wrap"><div><h3 class="break">${esc(x.name)}</h3><small class="muted">${date(x.at)} · ${ix+1} of ${snap.length}</small></div>${btn('Export snapshot','exportSnap','download','small',ix)}</div>
 <div class="thirds">${[['Records closed',x.status.filter(status=>done({status})).length,records().filter(done).length],['Evidence items',sum(x.evidence,v=>v),sum(records(),r=>r.claims.length)],['Tokens logged',sum(x.usage,v=>v),used()]].map(([l,b,a])=>`<div class="sub"><small class="muted">${l}</small><div class="big">${fmt(b)} ${icon('arrow')} ${fmt(a)}</div>${bar(pct(a,Math.max(b,a)),a>=b?'#64e7c4':'#e7ae64')}</div>`).join('')}</div>
 <div class="mono break muted">SHA-256 · ${x.digest}</div>
 <details><summary style="cursor:pointer">${changes.length} records with status or evidence changes</summary><div style="max-height:350px;overflow:auto">${changes.map(({r,i})=>`<button class="cmd" data-act="open" data-v="${i}"><span class="clip grow">${r.id} · ${esc(leaf(r.path))}</span><small>${x.status[i]} → ${r.status} · ${x.evidence[i]} → ${r.claims.length} items</small></button>`).join('')}</div></details>`:blank('Create a milestone to track change over time.')}</div>
 <section class="panel pad mt col"><div class="spread"><h2>Activity log</h2>${btn('Export log','logOut','download','small')}</div>
 <div class="timeline">${S.history.slice(0,150).map(e=>`<div class="event"><div class="spread"><strong class="break">${esc(e.text)}</strong><small class="muted">${esc(e.id)}</small></div><small class="muted">${date(e.at)}</small></div>`).join('')}</div><small class="muted">Showing the latest 150 events at most. The project retains up to 1,500.</small></section>`;
}
function reportsPage(){
 const formats=[['summary','Printable overview','Totals and status counts only. Print to PDF from the downloaded HTML.'],['markdown','Markdown report','Paths, summaries, decisions and assigned owners.'],['json','Review JSON','Imported records, annotations, evidence and all saved reviews.'],['sarif','SARIF 2.1.0','Record titles, reported levels, file references and review statuses.'],['receipts','Evidence receipts','File digests, record IDs and dates without paths or note contents.'],['save','Portable project','All records, budgets, snapshots and planner settings. Optional encryption.']];
 return head('Report center','Export locally. Inspect downloaded material before sharing.')+metrics()+
 `<div class="pair mt">${formats.map(([k,t,p])=>`<section class="panel pad col" style="height:100%"><div class="row"><div class="docico">${icon(k==='save'?'save':'reports')}</div><h2>${t}</h2></div><p class="muted grow">${p}</p><div>${btn(k==='save'?'Save project':'Download',k,'download','small')}</div></section>`).join('')}</div>
 <section class="panel pad col mt"><h2>Report source</h2><div class="break">${esc(S.origin)}</div><p class="mono muted break">${S.sourceHash?'SHA-256 · '+S.sourceHash:'No source digest for sample data'}</p>${S.sourceHash?'<div>'+btn('Check original','original','shield','small')+'</div>':''}</section>`;
}
function exportReport(kind){
 if(kind==='json')return jsonOut('daybreak-review.json',{name:S.name,example:S.demo,records:records()});
 if(kind==='sarif'){
 let results=records().map(r=>({...(r.rule?{ruleId:r.rule}:{}),level:({Critical:'error',High:'error',Medium:'warning',Low:'note',Info:'note',Unknown:'none'})[r.severity],message:{text:r.title},properties:{status:r.status,severity:r.severity},...(r.path==='(report level)'?{}:{locations:[{physicalLocation:{artifactLocation:{uri:encodeURI(r.path.replaceAll('\\','/')).replaceAll('#','%23').replaceAll('?','%3F')},...(r.line?{region:{startLine:r.line}}:{})}}]})}));
 return jsonOut('daybreak-review.sarif',{version:'2.1.0',runs:[{tool:{driver:{name:'Daybreak Review Studio'}},properties:{example:S.demo},results}]})
 }
 if(kind==='markdown'){
 let md=s=>String(s).replace(/[\r\n]+/g,' ').replace(/[\\`*_{}\[\]()<>#+.!|~-]/g,'\\$&');
 return download('daybreak-review.md','# '+md(S.name)+(S.demo?' · Sample':'')+'\n\n'+records().map(r=>'## '+r.id+' · '+md(r.title)+'\n\n'+[r.path,r.severity,r.status,r.owner||'Unassigned'].map(md).join(' · ')+'\n\n'+md(r.summary)+'\n\n'+md(r.notes)).join('\n\n'),'text/markdown')
 }
 const n=records().length;
 download('daybreak-overview.html',`<!doctype html><html lang="en"><meta charset="utf-8"><title>Daybreak review</title><style>body{font:16px/1.6 system-ui;max-width:760px;margin:70px auto;color:#142b35;padding:25px}strong{font-size:44px}progress{width:100%;accent-color:#168571}section{display:grid;grid-template-columns:1fr 2fr 50px;align-items:center;gap:18px;margin-bottom:12px}small{color:#46626c}</style><small>DAYBREAK / REVIEW STUDIO · ${date(now())} ${S.demo?'· SAMPLE DATA':''}</small><h1>Review progress</h1><strong>${pct(records().filter(done).length,n)}% closed</strong><p>${fmt(n)} records across ${fmt(files.length)} files · ${fmt(sum(records(),r=>r.claims.length))} linked items</p>${statuses.map(s=>{let count=records().filter(r=>r.status===s).length;return '<section>'+s+'<progress max="'+n+'" value="'+count+'"></progress><b>'+count+'</b></section>'}).join('')}<hr><p>Closed includes accepted and resolved items. Figures describe the imported report and review decisions only.</p></html>`,'text/html')
}
function settingsPage(){
 return head('Workspace settings','Manage this local session and file-based handoffs.')+
 `<div class="pair"><div class="panel pad col"><h2>Project</h2><p class="break">${esc(S.name)}</p><small class="muted">Created ${date(S.created)}</small><div class="row wrap">${btn('Rename','rename','edit')}${btn('Open project','load','folder')}${btn('Save project','save','save','primary')}</div><hr><h3>Local storage</h3>
 <p class="muted">Autosave keeps one unencrypted copy in this browser profile. Local file storage varies by browser. Export an encrypted project to keep a portable backup.</p>
 <div class="row wrap">${btn(auto?'Turn off autosave':'Enable autosave','auto','save')}${btn('Restore copy','restore','rotate')}${btn('Clear copy','clear','','danger')}</div></div>
 <div class="panel pad col"><h2>Offline mode</h2><div class="note">No API key required. This workspace makes no requests to providers and never executes imported content.</div>
 <p class="muted">Daybreak and Codex reports enter through file import. Muse Glimmer, Local Codex and OpenAI notes are entered manually in Model desk. The GPU planner uses your estimates.</p>
 <p class="muted">For private work, use a trusted browser profile. Reports, file names, annotations and outputs can contain sensitive information.</p><div>${btn('Quick guide','help','help')}</div></div></div>`;
}
function validate(p){
 const check=v=>{if(!v)throw Error('Invalid or incompatible Daybreak Studio project.')},str=x=>typeof x==='string',num=x=>Number.isSafeInteger(x)&&x>=0,arr=Array.isArray;
 check(p&&p.version===1&&str(p.name)&&str(p.origin)&&str(p.created)&&str(p.sourceHash)&&typeof p.demo==='boolean');
 check([p.midpoint,p.warning].every(x=>x===undefined||(num(x)&&x>0&&x<=100))&&p.midpoint!==100);
 check(arr(p.records)&&p.records.length>0&&p.records.length<=5000&&arr(p.wallets)&&arr(p.history)&&arr(p.ledger)&&arr(p.snapshots));
 check(num(p.total)&&p.total>=1&&p.total<=1e9&&num(p.reserve)&&num(p.paintSize)&&Number.isFinite(p.price)&&p.price>=0);
 const paths=new Set();
 p.records.forEach((r,i)=>{
 check(r&&r.id==='DB-'+String(i+1).padStart(4,'0')&&[r.path,r.title,r.detail,r.rule,r.sourceId,r.owner,r.summary,r.notes].every(str)&&r.path&&num(r.line)&&statuses.includes(r.status)&&severities.includes(r.severity)&&arr(r.claims)&&arr(r.annotations));
 paths.add(r.path);
 for(let c of r.claims)check(c&&[c.name,c.note,c.at,c.hash,c.kind].every(str)&&num(c.size)&&(!c.hash||/^[0-9a-f]{64}$/.test(c.hash)));
 for(let t of r.annotations)check(t&&num(t.chunk)&&str(t.note)&&str(t.at));
 });
 check(p.wallets.length===paths.size&&p.wallets.every(w=>w&&paths.delete(w.path)&&num(w.used)&&num(w.limit)&&w.used<=w.limit));
 check(sum(p.wallets,w=>w.limit)+p.reserve<=p.total);
 check(p.history.every(e=>e&&[e.at,e.text,e.id].every(str))&&p.ledger.every(e=>e&&[e.path,e.memo,e.at].every(str)&&num(e.n)));
 check(p.snapshots.length<=100);
 for(const s of p.snapshots)check(s&&str(s.name)&&str(s.at)&&typeof s.digest==='string'&&/^[a-f0-9]{64}$/.test(s.digest)&&arr(s.status)&&s.status.length===p.records.length&&s.status.every(x=>statuses.includes(x))&&arr(s.usage)&&s.usage.every(num)&&arr(s.evidence)&&s.evidence.every(num)&&s.evidence.length===p.records.length);
 return p
}
function b64(a){let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return btoa(s)}
function un64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0))}
async function key(pass,salt){
 const k=await crypto.subtle.importKey('raw',bytes(pass),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
async function lock(text,pass){
 const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv},await key(pass,salt),bytes(text));
 return {encrypted:'daybreak.v1',salt:b64(salt),iv:b64(iv),data:b64(new Uint8Array(data))}
}
async function unlock(v,pass){
 try{const b=await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(v.iv)},await key(pass,un64(v.salt)),un64(v.data));return validate(JSON.parse(new TextDecoder().decode(b)))}catch{throw Error('Incorrect passphrase or damaged project.')}
}
function saveDialog(){
 modal('Save portable project',`<p class="muted">Includes all saved notes, imported text, file names, evidence metadata and settings. Original artifacts are excluded. Unsaved form drafts are excluded.</p><label>Passphrase (optional)<input type="password" name="pass" minlength="12" autocomplete="new-password" placeholder="At least 12 characters for encryption"></label><label>Confirm passphrase<input type="password" name="again" autocomplete="new-password"></label><small class="muted">Leave both blank for plain JSON. An encrypted copy uses AES-GCM. Lost passphrases cannot be recovered.</small>`,'Download project',async d=>{
 if(d.pass!==d.again)throw Error('Passphrases do not match.');
 let raw=JSON.stringify(S);let out=d.pass?JSON.stringify(await lock(raw,d.pass)):raw;
 if(bytes(out).length>100*1024*1024)throw Error('This backup exceeds 100 MiB. Export smaller reports.');
 download('daybreak'+(d.pass?'.locked':'')+'.studio.json',out,'application/json');dirty=false;shell();toast('Project download requested')
 })
}
async function verifySnapshots(p){
 for(const snapshot of p.snapshots){
 const {digest,...data}=snapshot;
 if(digest!==await hash(JSON.stringify(data)))throw Error('A milestone differs from its stored checksum. Open a trusted backup.');
 }
 return p
}
function loadFile(file){
 if(file.size>100*1024*1024)throw Error('Projects must be under 100 MiB.');
 return file.text().then(async t=>{
 const v=JSON.parse(t);
 if(v?.encrypted==='daybreak.v1')modal('Unlock project','<label>Passphrase<input required type="password" autocomplete="off" name="pass"></label>','Unlock',async d=>replaceProject(await verifySnapshots(await unlock(v,d.pass)),true));
 else replaceProject(await verifySnapshots(validate(v)),true)
 })
}
async function importFile(f){
 if(f.size>10*1024*1024)throw Error('Reports are limited to 10 MiB.');
 const raw=await f.arrayBuffer();
 let p;
 try{p=parseReport(new TextDecoder().decode(raw),f.name)}
 catch(e){
 if(e.message!=='This report contains no review records.')throw e;
 const digest=await hash(raw);
 modal('No review records','<p class="muted">The selected report contains no entries. The current project is unchanged. An empty export does not establish coverage.</p><p class="mono break">SHA-256 · '+digest+'</p>','Download receipt',()=>jsonOut('daybreak-empty-receipt.json',{sha256:digest,bytes:raw.byteLength,records:0}));return
 }
 const s=init(p.name,p.records);s.sourceHash=await hash(raw);s.origin=f.name;
 replaceProject(s);toast('Imported '+fmt(s.records.length)+' records')
}
function switchTo(fn){if(!dirty)return fn();ask('Replace the current session?','There are unsaved changes. Save a portable project first to keep them.','Continue',fn)}
async function projectAction(a){
 if(a==='import')return switchTo(()=>pick('.json,.sarif,.md,.markdown,.txt',importFile));
 if(a==='load')return switchTo(()=>pick('.json',loadFile));
 if(a==='sample')return switchTo(()=>replaceProject(demoProject()));
 if(a==='save')return saveDialog();
 if(a==='rename')return modal('Rename project','<label>Name<input name="name" maxlength="120" required value="'+esc(S.name)+'"></label>','Rename',d=>{S.name=d.name;commit('Renamed project')});
 if(a==='restore'){
 try{let stored=localStorage.getItem(KEY);if(!stored)return toast('No browser copy found.');let p=await verifySnapshots(validate(JSON.parse(stored)));switchTo(()=>replaceProject(p,true))}catch{toast('No readable browser copy. Open an exported project instead.')}
 }
 if(a==='auto'){
 if(auto){auto=false;render();return toast('Autosave off. Existing browser copy retained.')}
 ask('Enable browser autosave?','This replaces the browser copy and stores project text in plain form on this device.','Enable',()=>{auto=true;remember();render()})
 }
 if(a==='clear')ask('Clear the browser copy?','This deletes the saved browser copy. The open session and your downloaded files remain.','Clear copy',()=>{localStorage.removeItem(KEY);auto=false;dirty=true;render()});
}


/* ===== EXTRAS ===== */
// Historical coverage uses positions in the original record array. No source files are read.
let replay=-1, playback=null;
function stopReplay(){clearTimeout(playback);playback=null}
function replayBar(){
 if(!S.snapshots.length)return '<p class="muted smalltext">Save a milestone to replay coverage on the terrain.</p>';
 const n=S.snapshots.length,i=replay<0?n:replay;
 return `<div class="row wrap">${ib(playback?'pause':'play','replay',playback?'Pause replay':'Play milestones')}<div class="grow" style="min-width:130px"><div class="spread tight"><span class="clip smalltext">${i===n?'Current review':esc(S.snapshots[i].name)}</span><small class="muted">${i+1} / ${n+1}</small></div><input aria-label="Coverage timeline" type="range" min="0" max="${n}" value="${i}" id="replay"></div>${btn('Now','live','clock','small')}</div>`;
}
function replayStep(){
 if(view!=='atlas'||$('#modal').open){stopReplay();return}
 if(replay===S.snapshots.length-1){stopReplay();replay=-1;render();return}
 replay++;layer='Coverage';playback=setTimeout(replayStep,1600);render()
}
function terrainSettings(){
 modal('Terrain display',`<label>Gradient midpoint · <span id="midValue">${S.midpoint||50}</span>%<input id="mid" type="range" name="mid" min="10" max="90" value="${S.midpoint||50}"></label>
 <small class="muted">Shift color contrast for coverage, evidence and budget. Heights and recorded values stay unchanged.</small>
 <label>Token warning at usage (%)<input type="number" name="warn" min="1" max="100" required value="${S.warning||85}"></label>
 <label><input type="checkbox" name="contrast" ${S.contrast?'checked':''}> Use a blue and gold severity palette</label>`,'Apply',d=>{S.midpoint=+d.mid;S.warning=+d.warn;S.contrast=!!d.contrast;commit('Updated display preferences')});
 $('#mid').oninput=e=>$('#midValue').textContent=e.target.value
}
function colorFor(k){return S.contrast?['#ffb644','#e79335','#c1a0ef','#599ce8','#3478b8','#9fabbc'][severities.indexOf(k)]:colors[k]}
function batch(){
 const w=wallet(),group=dir(w.path),set=files.filter(f=>dir(f.path)===group),current=sum(set,f=>f.wallet.limit),min=Math.max(...set.map(f=>f.wallet.used)),max=Math.floor((current+free())/set.length);
 if(max<min)return toast('There are not enough unallocated tokens for equal limits in this folder.');
 modal('Set folder allowances',`<p class="mono break">${esc(group)}</p><p class="muted">Set an equal limit for all ${fmt(set.length)} reported files directly in this folder. Current allowances total ${fmt(current)}.</p><label>Per file · ${fmt(min)} to ${fmt(max)} tokens<input id="folderLimit" type="number" min="${min}" max="${max}" value="${clamp(w.limit,min,max)}" required name="n"></label><div id="poolHint" class="note"></div>`,'Apply to '+set.length+' files',d=>{set.forEach(f=>f.wallet.limit=Number(d.n));commit('Changed '+set.length+' file allowances in '+group)});
 const update=()=>$('#poolHint').textContent='Pool after changes · '+fmt(current+free()-Number($('#folderLimit').value)*set.length)+' tokens';$('#folderLimit').oninput=update;update()
}
function radar(r){
 const values=[r.owner,r.summary,r.notes,r.claims.length,r.claims.some(c=>c.hash)],labels=['Owner','Summary','Decision','Evidence','Digest'];
 const p=(i,n=1)=>[150+Math.sin(i*Math.PI*.4)*68*n,98-Math.cos(i*Math.PI*.4)*68*n];
 const poly=n=>values.map((v,i)=>p(i,n).join(',')).join(' ');
 return `<svg viewBox="0 0 300 200" style="width:100%;max-height:210px" role="img" aria-label="Documentation completeness by field">
 ${[.33,.66,1].map(n=>`<polygon points="${poly(n)}" fill="#5394c709" stroke="#2d435b"/>`).join('')}
 ${values.map((v,i)=>`<path d="M150 98 L${p(i).join(' ')}" stroke="#2d435b"/><text x="${p(i,1.58)[0]}" y="${p(i,i?1.4:1.25)[1]+4}" fill="${v?'#9ed4ff':'#9aa9bf'}" font-size="12" text-anchor="middle">${labels[i]}</text>`).join('')}
 <polygon points="${values.map((v,i)=>p(i,v?1:0).join(',')).join(' ')}" stroke="#70b5ff" fill="#70b5ff30" stroke-width="1.7"/>
 ${values.map((v,i)=>`<circle cx="${p(i)[0]}" cy="${p(i)[1]}" r="4" stroke="#70b5ff" fill="${v?'#70b5ff':'#111827'}"/>`).join('')}</svg>`
}
function compareEvidence(){
 const r=rec(),names=['Local Codex','Muse Glimmer','OpenAI'];
 modal('Record comparison',`<p class="mono break">${r.id} · ${esc(r.path)}</p><div class="pair">
 <section class="sub"><h3>Imported record</h3><div class="pre mt">${esc(r.detail||r.title)}</div></section>
 <section class="col"><h3>Review notes</h3><div class="pre">${esc(r.summary||'No summary.')}</div><h4>Decision</h4><div class="pre">${esc(r.notes||'No decision yet.')}</div>
 ${names.map((n,i)=>`<div class="sub"><div class="spread wrap"><b>${n}</b><small class="muted">${esc(r.reviews?.[i]?.verdict||'Pending')}</small></div><div class="pre mt">${esc(r.reviews?.[i]?.note||'No saved note.')}</div></div>`).join('')}</section></div>`+btn('Done','close','check','primary'),960)
}
function readModelNote(i){
 const id=rec().id,session=S;
 pick('.txt,.md,.markdown',async f=>{
 if(S!==session||view!=='models'||rec().id!==id)return;
 if(f.size>40000)throw Error('Use a text review of up to 8,000 characters.');
 const val=await f.text();
 if(val.length>8000||!val.trim())throw Error('Use a nonempty text review of up to 8,000 characters.');
 const el=$('[data-mfield="note'+i+'"]');
 const apply=()=>{el.value=val;el.dispatchEvent(new Event('input',{bubbles:true}));toast('Review imported into the draft. Save reviews to keep it.')};
 if(el.value)ask('Replace the draft?','The text in this reviewer column will be replaced.','Replace',apply);else apply()
 })
}


/* ===== MAIN ===== */
function projectMenu(){
 modal('Workspace',`<div class="sub"><p class="break">${esc(S.name)}</p><small class="muted">${S.demo?'Sample data · ':''}${records().length} records · ${auto?'Autosave on':'Local session'}</small></div>`+btn('Save portable project','save','save','primary')+btn('Open saved project','load','folder')+btn('Restore browser copy','restore','history')+btn('Open sample project','sample','layers')+btn('Rename workspace','rename','edit'))
}
function help(){
 modal('Daybreak quick guide',`<p class="note">Works offline with existing reports. The sample workspace contains synthetic records. Importing a report starts a new session.</p>
 <h3>1. Bring in a report</h3><p class="muted">Choose Import report for a Daybreak JSON file, SARIF 2.1.0, a Codex findings list, or plain review notes in TXT or Markdown. Up to 10 MiB and 5,000 records. For exact severity use Daybreak JSON. SARIF levels without an explicit severity map error to High, warning to Medium and note or none to Info.</p>
 <h3>2. Explore the atlas</h3><p class="muted">Each tile is a file grouped by folder. Height and color encode the selected layer. Footprint is decorative. Severity uses the highest reported level for a file. Coverage counts accepted and resolved records. Evidence measures five documentation fields. Budget shows logged usage as a share of the file allowance. Select a file in the index to reach obscured tiles or another group of 500.</p>
 <h3>3. Record your review</h3><p class="muted">Open Context to annotate individual report sections and save a decision. Insert a citation ID in notes to link sections. Evidence links artifact digests. Keep original files and trusted receipts separately. Use Model desk to compare pasted notes or import text from each reviewer and plan GPU capacity.</p>
 <h3>4. Manage the budget</h3><p class="muted">Token allowances are planning limits. The brush sets an exact allowance per click until you select Done. Log actual consumption manually. Text estimates use four characters per token. The price simulator uses your own blended rate.</p>
 <h3>5. Keep your work</h3><p class="muted">Save edited forms before downloading a portable project. Use the project menu to reopen it. Browser autosave is optional and unencrypted. Create milestones to play coverage changes back on the atlas. A milestone tracks counts and statuses, while a project saves full review data. The display settings button adjusts gradient contrast and token warnings.</p>
 <div class="row"><kbd>Ctrl / ⌘ K</kbd> Search <kbd>Ctrl / ⌘ S</kbd> Save project</div>`+btn('Got it','close','check','primary'),625)
}
function search(){
 modal('Search workspace','<input autofocus id="cmdText" type="search" placeholder="File, record ID, owner or command…" aria-label="Search"><div style="max-height:53vh;overflow:auto" id="cmdList"></div>',null,null,610);
 const f=$('#cmdText');
 function results(){
 let q=f.value.trim().toLowerCase();
 let list=nav.filter(([v,n])=>n.toLowerCase().includes(q)).map(([v,n,i])=>`<button class="cmd" type="button" data-act="go" data-v="${v}">${icon(i)}${n}</button>`).join('');
 let matches=records().map((r,i)=>({r,i})).filter(({r})=>[r.id,r.path,r.owner,r.title,r.rule].some(x=>x.toLowerCase().includes(q))).sort((a,b)=>Number(b.r.pinned)-Number(a.r.pinned)).slice(0,60);
 $('#cmdList').innerHTML=list+matches.map(({r,i})=>`<button type="button" class="cmd" data-act="open" data-v="${i}">${icon(r.pinned?'bookmark':'file')}<span class="grow clip"><b>${esc(r.path)}</b><br><small class="muted">${r.id} · ${esc(r.title)}</small></span>${pill(r.severity)}</button>`).join('')||blank('No records or commands found.')
 }
 f.oninput=results;results();f.focus();
 f.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('#cmdList button')?.click()}}
}
function action(a,v){
 if(a==='menu')return $('#rail').classList.toggle('show');
 $('#rail').classList.remove('show');
 if($('#modal').open)$('#modal').close();
 if(a==='close')return;
 if(a==='replay'){if(playback){stopReplay();return render()}return replayStep()}
 if(a==='live'){stopReplay();replay=-1;return render()}
 if(a==='compare')return compareEvidence();
 if(a==='batch')return batch();
 if(a==='readModel')return readModelNote(+v);
 if(a==='terrainSettings')return terrainSettings();
 if(a==='go'){if(view!==v){brush=null;if(v==='budget')layer='Budget'}return go(v)}
 if(a==='project')return projectMenu();
 if(a==='help')return help();
 if(a==='search')return search();
 if(['sample','import','save','rename','load','restore','auto','clear'].includes(a))return projectAction(a);
 if(a==='record'||a==='adjacent'){choose(a==='record'?+v:(sel+Number(v)+records().length)%records().length);$('.fileitem.on')?.scrollIntoView({block:'nearest'});return}
 if(a==='file')return choose(v,view);
 if(a==='open')return choose(v,'context');
 if(a==='pin'){rec().pinned=!rec().pinned;return commit(rec().pinned?'Pinned review record':'Unpinned review record')}
 if(a==='part'||a==='partGo'){chunk=a==='partGo'?+v:clamp(chunk+Number(v),0,parts(rec()).length-1);return render()}
 if(a==='cite')return modal('Section citation','<label>Reference<input readonly value="'+cite(rec(),chunk)+'"></label><p class="muted">Paste this reference into a summary, decision, evidence note or annotation in this project.</p>'+btn('Done','close'));
 if(a==='citation'){[sel,chunk]=v.split(',').map(Number);return go('context')}
 if(a==='annotate')return modal('Annotate '+cite(rec(),chunk),'<label>Review note<textarea name="note" maxlength="12000" required></textarea></label>','Save note',d=>{rec().annotations.push({chunk,note:d.note,at:now()});commit('Annotated '+cite(rec(),chunk))});
 if(a==='edit')return editRecord();
 if(a==='capture')return capture();
 if(a==='verify')return verify(rec().claims[+v]);
 if(a==='original')return verify({hash:S.sourceHash});
 if(a==='receipts')return receipts();
 if(a==='snapshot')return takeSnapshot();
 if(a==='time'){timepoint=clamp((timepoint<0?S.snapshots.length-1:timepoint)+Number(v),0,S.snapshots.length-1);return render()}
 if(a==='exportSnap')return jsonOut('daybreak-snapshot.json',S.snapshots[+v]);
 if(a==='logOut')return jsonOut('daybreak-log.json',S.history);
 if(['json','markdown','sarif','summary'].includes(a))return exportReport(a);
 if(a==='layer'){stopReplay();replay=-1;layer=v;brush=null}
 if(a==='zoom')zoom=clamp(zoom+Number(v)*.15,.5,2.1);
 if(a==='rotate')angle=(angle+45)%360;
 if(a==='reset'){angle=0;zoom=1}
 if(a==='endpaint')brush=null;
 if(['layer','zoom','rotate','reset','endpaint'].includes(a))return render();
 if(a==='page'||a==='sort'){
 if(a==='page')page+=Number(v);else{reverse=sort===v?!reverse:false;sort=v;page=0}
 $('#tableBody').innerHTML=tableBody();return
 }
 if(a==='wallet'&&v!==''){choose(v)}
 if(['wallet','brush','distribute','release','log','limits'].includes(a))return budgetAction(a);
}
document.addEventListener('click',e=>{
 const m=e.target.closest('[data-model]');if(m){window.modelAction(m.dataset.model,m);return}
 const b=e.target.closest('[data-act]');if(!b){if(!e.target.closest('#rail'))$('#rail').classList.remove('show');return}
 action(b.dataset.act,b.dataset.v??'')
});
document.addEventListener('input',e=>{if(e.target.id==='filterText'){query=e.target.value;page=0;$('#tableBody').innerHTML=tableBody()}});
document.addEventListener('change',e=>{
 if(e.target.id==='statusFilter'){filter=e.target.value;page=0;$('#tableBody').innerHTML=tableBody()}
 if(e.target.id==='replay'){stopReplay();layer='Coverage';replay=+e.target.value===S.snapshots.length?-1:+e.target.value;render()}
 if(e.target.id==='time'){timepoint=Number(e.target.value);render()}
});
document.addEventListener('keydown',e=>{
 if($('#modal').open)return;
 if((e.metaKey||e.ctrlKey)&&['k','s'].includes(e.key.toLowerCase())){e.preventDefault();if(e.key.toLowerCase()==='k')search();else saveDialog()}
 if(e.key==='Escape'){$('#rail').classList.remove('show');if(brush!==null){brush=null;render()}}
 if(e.target.matches('tr[data-act]')&&['Enter',' '].includes(e.key)){e.preventDefault();e.target.click()}
});
window.addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue=''}});
replaceProject(demoProject());
try{if(localStorage.getItem(KEY))toast('Saved browser copy available in the workspace menu.')}catch{}

</script></body></html>
'''

if __name__ == "__main__":
    raise SystemExit(main())
