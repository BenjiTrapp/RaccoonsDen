// shoot.mjs — capture one screenshot per console card for the wiki Feature Tour.
//
// WHY A SEPARATE DRIVER. The card list comes from the tour manifest (`wiki-tour -dump-cards`),
// so there is one source for "which cards exist" and this file cannot drift from it.
//
// WHY CDP AND NOT THE DEVELOPMENT BROWSER PANEL. That panel renders this console soft and
// cannot composite the sandboxed mirror iframe at all. The containerised Chromium can, which
// is why the shots go through it.
//
// THE RULE THAT MATTERS: every capture waits for its own `Ready` predicate from the manifest
// and prints whether it held. An earlier round of screenshots slipped by one because an async
// render was photographed before it finished, and the file named after the refusal contained
// the plan — evidence of something it did not show. Where a predicate never becomes true the
// image is still written and the failure is printed, so the generator can mark the entry
// honestly rather than quietly shipping a wrong picture.
import { writeFileSync, mkdirSync } from 'node:fs';

const [cdpBase, consolePort, outDir, cardsJSON] = process.argv.slice(2, 6);
const cards = JSON.parse(cardsJSON);
mkdirSync(outDir, { recursive: true });

for (const t of (await (await fetch(cdpBase + '/json/list')).json())
  .filter(t => t.type === 'page' && t.url.includes(consolePort))) {
  await fetch(cdpBase + '/json/close/' + t.id);
}

const ws = new WebSocket((await (await fetch(cdpBase + '/json/version')).json()).webSocketDebuggerUrl);
let id = 0; const pending = new Map();
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m.result || m.error); pending.delete(m.id); }
};
const call = (method, params = {}, session) => Promise.race([
  new Promise(r => {
    const i = ++id; pending.set(i, r);
    ws.send(JSON.stringify(session ? { id: i, method, params, sessionId: session } : { id: i, method, params }));
  }),
  new Promise(r => setTimeout(() => r({ __timeout: 1 }), 25000)),
]);
await new Promise(r => ws.onopen = r);

const target = await call('Target.createTarget', { url: 'http://fld-a-op:' + consolePort + '/' });
await new Promise(r => setTimeout(r, 5000));
const session = (await call('Target.attachToTarget', { targetId: target.targetId, flatten: true })).sessionId;
await call('Runtime.enable', {}, session);
await call('Page.enable', {}, session);
await call('Page.bringToFront', {}, session);
await call('Emulation.setDeviceMetricsOverride',
  { width: 1560, height: 1040, deviceScaleFactor: 1, mobile: false }, session);

const ev = async expr =>
  (await call('Runtime.evaluate', { expression: expr, returnByValue: true }, session)).result?.value;
const wait = ms => new Promise(r => setTimeout(r, ms));

// Wait for the planner's peer list once: several cards render peers, and a card photographed
// before the mesh data arrives shows a loading state that looks like emptiness.
await ev(`(openRouteCard(),'ok')`);
for (let i = 0; i < 40; i++) {
  if (await ev(`((rrState && rrState.peers) ? rrState.peers.length : 0) > 0`)) break;
  await wait(400);
}
await ev(`(closeRouteCard(),'ok')`);

let ok = 0, missed = 0;
for (const card of cards) {
  const name = card.ID.replace(/-card$/, '');
  // Close whatever is open so one card's window does not sit on top of the next.
  await ev(`document.querySelectorAll('.vc-card.open, .notepad-card, .flow-card')
    .forEach(c => c.classList.remove('open'));'ok'`);
  await ev(`(function(){ try { ${card.Open}; return 'ok'; } catch (e) { return 'ERR ' + e.message; } })()`);

  let ready = false;
  if (card.Ready) {
    for (let i = 0; i < 40; i++) {
      if (await ev(`(function(){ try { return !!(${card.Ready}); } catch (e) { return false; } })()`)) {
        ready = true; break;
      }
      await wait(400);
    }
  } else {
    ready = true; await wait(800);
  }
  await wait(500);
  const png = await call('Page.captureScreenshot', { format: 'png' }, session);
  if (png && png.data) {
    writeFileSync(`${outDir}/${name}.png`, Buffer.from(png.data, 'base64'));
    console.log(`${ready ? 'ok  ' : 'WARN'} ${name}.png${ready ? '' : '  (its ready predicate never held — the image may show a loading state)'}`);
    ready ? ok++ : missed++;
  } else {
    console.log(`FAIL ${name}: no image came back`);
    missed++;
  }
}
console.log(`shots: ${ok} asserted, ${missed} questionable`);
process.exit(0);
