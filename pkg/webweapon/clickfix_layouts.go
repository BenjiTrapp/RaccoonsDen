package webweapon

// The seven ClickFix brand layouts, ported faithfully from ClickMyPayload
// (shaheeryasirofficial/ClickMyPayload, MIT — credits Maverick and GhostOverflow).
//
// WHAT IS 1:1 AND WHAT IS NOT, precisely:
//
//	1:1 — the per-brand DOM, the CSS (card radii, padding, shadows, dividers),
//	      the animations (Cloudflare's spin-in shield, Akamai's spinner and
//	      staggered step fades, Fastly's pulse icon, Microsoft's/GitHub's card
//	      fade-up), the Google reCAPTCHA widget shape, the three-step wording,
//	      the decoy-token command box with its "Copied" badge, the fake progress
//	      bar with per-brand status messages, the per-brand footers, and
//	      Cloudflare's Ray-ID line.
//
//	NOT 1:1, deliberately, two things:
//	  • LOGOS. The originals embed the real brand marks as SVG path data. Those
//	    are trademarks (MIT covers their code, not the marks), and identical path
//	    data in every copy of the generator is a perfect static signature. The
//	    marks here are our own primitive-shape approximations.
//	  • FONTS. Four of the seven originals `@import` from fonts.googleapis.com,
//	    which makes the lure phone home to Google on open and breaks this
//	    package's standalone-document contract. These use system font stacks, so
//	    the page stays one self-contained file with no outbound request.
//
// Every colour the original hardcodes is a placeholder here, so the designer's
// accent/card/page overrides stay live on all seven layouts — the original only
// allowed that on its "custom" template.
//
// Placeholders: see layoutKeys in render.go. Each layout must consume all of them.

// cfLayout — Cloudflare browser check. Dark interstitial, logo row above the card,
// spin-in shield, numbered steps that slide in, Ray ID footer line.
const cfLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;color:var(--text)}
  .wrap{width:100%;max-width:480px;padding:20px}
  .logo-row{display:flex;align-items:center;gap:12px;margin-bottom:32px}
  .logo-icon{width:32px;height:32px;flex-shrink:0}
  .logo-text{font-size:20px;font-weight:600;color:#fff;letter-spacing:-0.02em}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:32px;margin-bottom:16px}
  .shield{width:56px;height:56px;margin:0 auto 20px;display:block;animation:spin-in .6s ease forwards}
  @keyframes spin-in{from{transform:scale(0) rotate(-180deg);opacity:0}to{transform:scale(1) rotate(0);opacity:1}}
  h2{font-size:18px;font-weight:600;text-align:center;margin-bottom:8px;letter-spacing:-0.01em}
  .sub{font-size:13px;color:var(--sub);text-align:center;line-height:1.6;margin-bottom:24px}
  .steps{background:var(--cmdbg);border:1px solid var(--bd);border-radius:8px;padding:20px;margin-bottom:20px}
  .step{display:flex;align-items:flex-start;gap:12px;margin-bottom:14px;opacity:0;transform:translateX(-12px);animation:slide-in .4s ease forwards}
  .step:nth-child(1){animation-delay:.1s}.step:nth-child(2){animation-delay:.25s}.step:nth-child(3){animation-delay:.4s}
  .step:last-child{margin-bottom:0}
  @keyframes slide-in{to{opacity:1;transform:none}}
  .step-num{width:24px;height:24px;border-radius:50%;background:var(--accent);color:#fff;font-size:12px;font-weight:700;flex-shrink:0;display:flex;align-items:center;justify-content:center}
  .step-text{font-size:13px;color:var(--sub);line-height:1.5}.step-text strong{color:var(--text)}
  .cmd-box{background:var(--cmdbg);border:1px solid #444;border-radius:6px;padding:12px 14px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin-bottom:20px;position:relative;cursor:pointer;transition:border-color .2s;user-select:none}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:8px;right:8px;background:var(--accent);color:#fff;font-size:10px;font-weight:700;padding:2px 8px;border-radius:4px;opacity:0;transition:opacity .3s}
  .btn{width:100%;padding:12px;background:var(--accent);color:#fff;font-size:14px;font-weight:600;border:none;border-radius:6px;cursor:pointer;transition:filter .2s;font-family:inherit}
  .btn:hover{filter:brightness(1.1)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:3px;background:var(--bd);border-radius:2px;margin-top:16px;display:none;overflow:hidden}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);text-align:center;margin-top:10px;min-height:16px}
  .footer{font-size:12px;color:var(--sub);text-align:center}
  .footer a{color:var(--accent);text-decoration:none}
  .ray-id{font-size:11px;color:#555;text-align:center;margin-top:8px;font-family:{{mono}}}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="logo-row">
    {{logo}}
    <span class="logo-text">{{brand}}</span>
  </div>
  <div class="card">
    <svg class="shield" viewBox="0 0 64 64">
      <path d="M32 4 L56 14 L56 34 C56 48 45 58 32 62 C19 58 8 48 8 34 L8 14 Z" fill="none" stroke="var(--accent)" stroke-width="3"/>
      <path d="M22 32 L29 39 L42 26" stroke="var(--accent)" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <h2>{{heading}}</h2>
    <p class="sub">{{subtext}}</p>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" id="cmd" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
  </div>
  <div class="footer">{{footer}}</div>
  <div class="ray-id">Ray ID: {{ray_id}} &bull; {{timestamp}}</div>
</div>
<script>
var MSGS={{status_msgs}};
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// msLayout — Microsoft account verification. Light, square corners (border-radius
// 2px), left-rule steps, card fade-in.
const msLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;color:var(--text)}
  .wrap{width:100%;max-width:460px;padding:20px}
  .logo-row{display:flex;align-items:center;gap:10px;margin-bottom:28px}
  .logo-text{font-size:20px;color:var(--text);font-weight:400}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:2px;padding:44px 44px 36px;box-shadow:0 2px 6px rgba(0,0,0,.1);animation:fade-in .4s ease}
  @keyframes fade-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
  .steps{margin:20px 0;border-left:3px solid var(--accent);padding-left:16px}
  .step{margin-bottom:14px;font-size:13px;color:var(--sub);line-height:1.5}.step strong{color:var(--text)}
  .step:last-child{margin-bottom:0}
  .cmd-box{background:var(--cmdbg);border:1px solid #d1d1d1;border-radius:2px;padding:10px 12px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin:16px 0;cursor:pointer;position:relative;transition:border-color .15s;user-select:none}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:6px;right:8px;background:var(--accent);color:#fff;font-size:10px;padding:2px 6px;border-radius:2px;opacity:0;transition:opacity .25s}
  h2{font-size:24px;font-weight:600;margin-bottom:8px;color:var(--text);letter-spacing:-0.01em}
  .sub{font-size:14px;color:var(--sub);line-height:1.6;margin-bottom:20px}
  .btn{width:100%;padding:10px;background:var(--accent);color:#fff;font-size:14px;font-weight:600;border:none;cursor:pointer;transition:background .15s;font-family:inherit}
  .btn:hover{background:var(--accent2)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:2px;background:var(--bd);margin-top:12px;display:none}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);margin-top:8px;min-height:16px}
  .footer{font-size:11px;color:#a19f9d;text-align:center;margin-top:24px}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="logo-row">
    {{logo}}
    <span class="logo-text">{{brand}}</span>
  </div>
  <div class="card">
    <h2>{{heading}}</h2>
    <p class="sub">{{subtext}}</p>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
  </div>
  <div class="footer">{{footer}}</div>
</div>
<script>
var MSGS={{status_msgs}};
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// akLayout — Akamai access check. Dark, infinite spinner, divider, dot steps with
// staggered fades.
const akLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;color:var(--text)}
  .wrap{width:100%;max-width:470px;padding:20px}
  .logo-row{display:flex;align-items:center;gap:10px;margin-bottom:28px}
  .logo-text{font-size:19px;font-weight:600;color:#fff}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:36px}
  .spinner{width:48px;height:48px;border:3px solid var(--bd);border-top-color:var(--accent);border-radius:50%;animation:spin .8s linear infinite;margin:0 auto 24px}
  @keyframes spin{to{transform:rotate(360deg)}}
  h2{font-size:17px;font-weight:600;text-align:center;margin-bottom:10px}
  .sub{font-size:13px;color:var(--sub);text-align:center;line-height:1.6;margin-bottom:22px}
  .divider{height:1px;background:var(--bd);margin:0 0 22px}
  .steps{display:flex;flex-direction:column;gap:14px;margin-bottom:22px}
  .step{display:flex;align-items:center;gap:12px;opacity:0;animation:fade .3s ease forwards}
  .step:nth-child(1){animation-delay:.1s}.step:nth-child(2){animation-delay:.25s}.step:nth-child(3){animation-delay:.4s}
  @keyframes fade{to{opacity:1}}
  .step-dot{width:7px;height:7px;border-radius:50%;background:var(--accent);flex-shrink:0}
  .step-text{font-size:13px;color:var(--sub);line-height:1.5}.step-text strong{color:var(--text)}
  .cmd-box{background:var(--cmdbg);border:1px solid var(--bd);border-radius:6px;padding:12px 14px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin-bottom:20px;position:relative;cursor:pointer;user-select:none;transition:border-color .2s}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:8px;right:8px;background:var(--accent);color:#fff;font-size:10px;font-weight:600;padding:2px 7px;border-radius:3px;opacity:0;transition:opacity .25s}
  .btn{width:100%;padding:12px;background:var(--accent);color:#fff;font-size:14px;font-weight:600;border:none;border-radius:6px;cursor:pointer;transition:filter .2s;font-family:inherit}
  .btn:hover{filter:brightness(1.1)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:3px;background:var(--bd);border-radius:2px;margin-top:14px;display:none;overflow:hidden}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);text-align:center;margin-top:10px;min-height:16px}
  .footer{font-size:11px;color:#333;text-align:center;margin-top:20px}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="logo-row">
    {{logo}}
    <span class="logo-text">{{brand}}</span>
  </div>
  <div class="card">
    <div class="spinner"></div>
    <h2>{{heading}}</h2>
    <p class="sub">{{subtext}}</p>
    <div class="divider"></div>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
  </div>
  <div class="footer">{{footer}}</div>
</div>
<script>
var MSGS={{status_msgs}};
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// ggLayout — Google reCAPTCHA. Light, centred, the widget box with its own
// checkbox, steps below.
const ggLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;color:var(--text)}
  .wrap{width:100%;max-width:450px;padding:20px}
  .logo{display:flex;justify-content:center;margin-bottom:26px}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:40px 40px 32px;text-align:center}
  h2{font-size:22px;font-weight:400;margin-bottom:10px;color:var(--text)}
  .sub{font-size:14px;color:var(--sub);line-height:1.6;margin-bottom:22px}
  .recaptcha-box{border:1px solid #c1c1c1;border-radius:3px;padding:16px;background:var(--cmdbg);display:flex;align-items:center;gap:16px;margin-bottom:20px;text-align:left}
  .check-wrap{width:26px;height:26px;border:2px solid #c1c1c1;border-radius:2px;background:#fff;flex-shrink:0;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:.15s}
  .check-wrap.on{background:var(--accent);border-color:var(--accent)}
  .check-icon{color:#fff;font-size:17px;line-height:1;opacity:0;transition:.15s}
  .check-wrap.on .check-icon{opacity:1}
  .rc-label{font-size:14px;color:var(--text)}
  .rc-logo{margin-left:auto;text-align:center}
  .rc-logo-text{display:block;font-size:9px;color:#9aa0a6;line-height:1.3;margin-top:3px}
  .steps{text-align:left;margin-bottom:20px}
  .step{font-size:13px;color:var(--sub);line-height:1.9}.step strong{color:var(--text)}
  .cmd-box{background:var(--cmdbg);border:1px solid #dadce0;border-radius:4px;padding:11px 13px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin-bottom:20px;position:relative;cursor:pointer;user-select:none;text-align:left;transition:border-color .15s}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:7px;right:8px;background:var(--accent);color:#fff;font-size:10px;padding:2px 6px;border-radius:3px;opacity:0;transition:opacity .25s}
  .btn{padding:10px 24px;background:var(--accent);color:#fff;font-size:14px;font-weight:500;border:none;border-radius:4px;cursor:pointer;transition:background .15s;font-family:inherit}
  .btn:hover{filter:brightness(1.08)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:3px;background:var(--bd);border-radius:2px;margin-top:16px;display:none;overflow:hidden}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);margin-top:10px;min-height:16px}
  .footer{font-size:11px;color:#70757a;text-align:center;margin-top:24px}
  .footer a{color:var(--accent);text-decoration:none}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="logo">{{logo}}</div>
  <div class="card">
    <h2>{{heading}}</h2>
    <p class="sub">{{subtext}}</p>
    <div class="recaptcha-box">
      <div class="check-wrap" id="rc" onclick="toggleCheck()"><span class="check-icon">&#10003;</span></div>
      <span class="rc-label">I'm not a robot</span>
      <div class="rc-logo">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l4 2"/></svg>
        <span class="rc-logo-text">{{brand}}<br>Privacy &ndash; Terms</span>
      </div>
    </div>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
  </div>
  <div class="footer">{{footer}}</div>
</div>
<script>
var MSGS={{status_msgs}};
function toggleCheck(){var r=document.getElementById('rc');if(r){r.classList.add('on');}}
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// ghLayout — GitHub device/account verification. Dark, an alert strip above the
// steps, numbered step pills, card fade-up.
const ghLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;color:var(--text)}
  .wrap{width:100%;max-width:460px;padding:20px}
  .logo-row{display:flex;align-items:center;gap:10px;margin-bottom:26px;justify-content:center}
  .logo-text{font-size:19px;font-weight:600;color:var(--text)}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:32px;animation:fade-up .4s ease}
  @keyframes fade-up{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
  h2{font-size:18px;font-weight:600;margin-bottom:8px}
  .sub{font-size:13px;color:var(--sub);line-height:1.6;margin-bottom:18px}
  .alert{display:flex;gap:10px;align-items:flex-start;background:rgba(187,128,9,.12);border:1px solid rgba(187,128,9,.4);border-radius:6px;padding:11px 13px;margin-bottom:20px}
  .alert-icon{font-size:14px;line-height:1.3;color:#d29922}
  .alert-text{font-size:12px;color:var(--sub);line-height:1.5}
  .steps{display:flex;flex-direction:column;gap:13px;margin-bottom:20px}
  .step{display:flex;align-items:flex-start;gap:11px;font-size:13px;color:var(--sub);line-height:1.5}
  .step strong{color:var(--text)}
  .step-num{width:21px;height:21px;border-radius:50%;background:var(--accent);color:#fff;font-size:11px;font-weight:600;flex-shrink:0;display:flex;align-items:center;justify-content:center}
  .cmd-box{background:var(--cmdbg);border:1px solid var(--bd);border-radius:6px;padding:11px 13px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin-bottom:18px;position:relative;cursor:pointer;user-select:none;transition:border-color .2s}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:7px;right:8px;background:var(--accent);color:#fff;font-size:10px;font-weight:600;padding:2px 7px;border-radius:10px;opacity:0;transition:opacity .25s}
  .btn{width:100%;padding:10px;background:var(--accent);color:#fff;font-size:14px;font-weight:600;border:1px solid rgba(240,246,252,.1);border-radius:6px;cursor:pointer;transition:filter .2s;font-family:inherit}
  .btn:hover{filter:brightness(1.1)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:3px;background:var(--bd);border-radius:2px;margin-top:14px;display:none;overflow:hidden}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);text-align:center;margin-top:10px;min-height:16px}
  .footer{font-size:11px;color:#484f58;text-align:center;margin-top:20px}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="logo-row">
    {{logo}}
    <span class="logo-text">{{brand}}</span>
  </div>
  <div class="card">
    <h2>{{heading}}</h2>
    <p class="sub">{{subtext}}</p>
    <div class="alert">
      <span class="alert-icon">&#9888;</span>
      <span class="alert-text">Your account requires a one-time confirmation step before you can continue.</span>
    </div>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
  </div>
  <div class="footer">{{footer}}</div>
</div>
<script>
var MSGS={{status_msgs}};
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// ftLayout — Fastly access verification. Near-black, a pulsing square accent icon,
// plain text steps, uppercase button.
const ftLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;color:var(--text)}
  .wrap{width:100%;max-width:460px;padding:20px}
  .logo-row{display:flex;align-items:center;gap:10px;margin-bottom:26px}
  .logo-text{font-size:19px;font-weight:800;color:#fff;letter-spacing:-.02em}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:4px;padding:36px}
  .icon-wrap{width:56px;height:56px;background:var(--accent);border-radius:4px;display:flex;align-items:center;justify-content:center;margin:0 auto 24px;animation:pulse-scale .6s ease forwards}
  @keyframes pulse-scale{from{transform:scale(.6);opacity:0}to{transform:scale(1);opacity:1}}
  h2{font-size:17px;font-weight:700;text-align:center;margin-bottom:10px;letter-spacing:-.01em}
  .sub{font-size:13px;color:var(--sub);text-align:center;line-height:1.6;margin-bottom:22px}
  .steps{display:flex;flex-direction:column;gap:12px;margin-bottom:22px}
  .step{font-size:13px;color:var(--sub);line-height:1.55;padding-left:14px;border-left:2px solid var(--bd)}
  .step strong{color:var(--text)}
  .cmd-box{background:var(--cmdbg);border:1px solid var(--bd);border-radius:4px;padding:12px 14px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin-bottom:20px;position:relative;cursor:pointer;user-select:none;transition:border-color .2s}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:8px;right:8px;background:var(--accent);color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:3px;opacity:0;transition:opacity .25s}
  .btn{width:100%;padding:13px;background:var(--accent);color:#fff;font-size:13px;font-weight:700;letter-spacing:.04em;border:none;border-radius:4px;cursor:pointer;transition:filter .2s;font-family:inherit}
  .btn:hover{filter:brightness(1.1)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:3px;background:var(--bd);margin-top:14px;display:none;overflow:hidden}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);text-align:center;margin-top:10px;min-height:16px}
  .footer{font-size:11px;color:#333;text-align:center;margin-top:20px}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="logo-row">
    {{logo}}
    <span class="logo-text">{{brand}}</span>
  </div>
  <div class="card">
    <div class="icon-wrap">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2L4 14h6l-1 8 9-12h-6z"/></svg>
    </div>
    <h2>{{heading}}</h2>
    <p class="sub">{{subtext}}</p>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
  </div>
  <div class="footer">{{footer}}</div>
</div>
<script>
var MSGS={{status_msgs}};
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// genericLayout — the project's own neutral check page, kept as the default so a
// build that names no brand looks like nothing in particular. Same contract as the
// brand layouts.
const genericLayout = `<!DOCTYPE html>
<html lang="{{lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{{title}}</title>
<style>
  :root{--accent:{{accent}};--accent2:{{accent_dark}};--bg:{{bg}};--card:{{card}};--bd:{{border}};--text:{{text}};--sub:{{sub}};--cmdbg:{{cmd_bg}};--cmdtext:{{cmd_text}}}
  {{dark_block}}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);font-family:{{font}};display:flex;align-items:center;justify-content:center;min-height:100vh;color:var(--text);padding:20px}
  .wrap{width:100%;max-width:520px}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:28px 30px;box-shadow:0 8px 30px rgba(0,0,0,.08)}
  .top{display:flex;align-items:center;gap:10px;margin-bottom:14px}
  h2{font-size:20px;font-weight:600}
  .sub{color:var(--sub);font-size:14px;margin-bottom:20px;line-height:1.5}
  .steps{display:flex;flex-direction:column;gap:12px;margin-bottom:18px}
  .step{display:flex;align-items:flex-start;gap:11px;font-size:13px;color:var(--sub);line-height:1.5}
  .step strong{color:var(--text)}
  .step-num{width:22px;height:22px;border-radius:50%;background:var(--accent);color:#fff;font-size:11px;font-weight:600;flex-shrink:0;display:flex;align-items:center;justify-content:center}
  .cmd-box{background:var(--cmdbg);border:1px solid var(--bd);border-radius:8px;padding:11px 13px;font-family:{{mono}};font-size:12px;color:var(--cmdtext);word-break:break-all;margin-bottom:18px;position:relative;cursor:pointer;user-select:none}
  .cmd-box:hover{border-color:var(--accent)}
  .copied-badge{position:absolute;top:7px;right:8px;background:var(--accent);color:#fff;font-size:10px;font-weight:600;padding:2px 7px;border-radius:4px;opacity:0;transition:opacity .25s}
  .btn{width:100%;padding:11px;background:var(--accent);color:#fff;font-size:14px;font-weight:600;border:0;border-radius:8px;cursor:pointer;font-family:inherit}
  .btn:hover{filter:brightness(1.08)}
  .btn:disabled{opacity:.7;cursor:default}
  .progress{height:3px;background:var(--bd);border-radius:2px;margin-top:14px;display:none;overflow:hidden}
  .progress-fill{height:100%;background:var(--accent);width:0;transition:width .3s}
  .status{font-size:12px;color:var(--sub);text-align:center;margin-top:10px;min-height:16px}
  .footer{font-size:11px;color:var(--sub);text-align:center;margin-top:18px}
</style>
</head>
<body>
<div class="wrap">
  {{banner}}
  <div class="card">
    <div class="top">{{logo}}<h2>{{heading}}</h2></div>
    <p class="sub">{{subtext}}</p>
    <div class="steps">{{steps}}</div>
    <div class="cmd-box" onclick="copyCmd()">
      <span id="cmd-text">{{decoy}}</span>
      <span class="copied-badge" id="badge">{{copied}}</span>
    </div>
    <button class="btn" id="btn" onclick="verify()">{{button}}</button>
    <div class="progress" id="prog"><div class="progress-fill" id="fill"></div></div>
    <div class="status" id="status"></div>
    <div class="footer">{{footer}} &middot; {{brand}}</div>
  </div>
</div>
<script>
var MSGS={{status_msgs}};
{{l10n_js}}
{{js}}
</script>
</body>
</html>`

// customLayout — fully operator-coloured, like the original's template 7.
const customLayout = genericLayout
