'use strict';

// Tamper rule panel. Loaded after app.js and shares its globals.

$('btn-rules').addEventListener('click', () => {
  const hidden = el.rulesPanel.classList.toggle('hidden');
  $('btn-rules').classList.toggle('active', !hidden);
});

$('rules-close').addEventListener('click', () => {
  el.rulesPanel.classList.add('hidden');
  $('btn-rules').classList.remove('active');
});

async function loadRules() {
  state.rules = (await api('api/rules')) || [];
  renderRules();
}

function renderRules() {
  if (!state.rules.length) {
    el.ruleList.innerHTML = '<li class="rule"><span class="note">No rules. '
      + 'Traffic passes through untouched.</span></li>';
    return;
  }
  el.ruleList.innerHTML = state.rules.map((r) => {
    const detail = r.action === 'delay'
      ? `${r.delayMs}ms`
      : r.action === 'drop'
        ? `drop ${r.direction === 'in' ? 'inbound' : 'outbound'}`
        : `${esc(r.pattern)} \u2192 ${esc(r.replace)}`;
    return `<li class="rule" data-id="${r.id}">
      <div class="rule-head">
        <input type="checkbox" class="rule-toggle" ${r.enabled ? 'checked' : ''}
               title="Enable or disable">
        <span class="rule-name">${esc(r.name || 'rule ' + r.id)}</span>
        <span class="rule-act">${esc(r.action)}</span>
        <button type="button" class="icon rule-edit" title="Edit">&#9998;</button>
        <button type="button" class="icon rule-del" title="Delete">&times;</button>
      </div>
      <div class="rule-body">
        ${r.direction === 'in' ? 'in' : 'out'}
        ${r.target ? ' @ ' + esc(r.target) : ''}
        &nbsp;${detail}
      </div>
      <div class="rule-hits">${r.hits} hit${r.hits === 1 ? '' : 's'}${
        r.limit ? ' of max ' + r.limit : ''}</div>
    </li>`;
  }).join('');
}

el.ruleList.addEventListener('click', async (ev) => {
  const li = ev.target.closest('.rule');
  if (!li || !li.dataset.id) return;
  const id = Number(li.dataset.id);
  const rule = state.rules.find((r) => r.id === id);
  if (!rule) return;

  if (ev.target.classList.contains('rule-del')) {
    await api('api/rules/' + id, { method: 'DELETE' });
    await loadRules();
    return;
  }
  if (ev.target.classList.contains('rule-edit')) {
    openRuleForm(rule);
    return;
  }
  if (ev.target.classList.contains('rule-toggle')) {
    await saveRule({ ...rule, enabled: ev.target.checked });
  }
});

$('rule-add').addEventListener('click', () => openRuleForm(null));
$('rule-cancel').addEventListener('click', () => el.ruleForm.classList.add('hidden'));

function openRuleForm(rule) {
  el.ruleForm.classList.remove('hidden');
  $('rule-error').classList.add('hidden');
  $('rule-form-title').textContent = rule ? 'Edit Rule' : 'New Rule';
  $('rule-id').value = rule ? rule.id : '';
  $('rule-name').value = rule ? rule.name : '';
  $('rule-direction').value = rule ? rule.direction : 'in';
  $('rule-action').value = rule ? rule.action : 'modify';
  $('rule-target').value = rule ? rule.target : '';
  $('rule-pattern').value = rule ? rule.pattern : '';
  $('rule-replace').value = rule ? rule.replace : '';
  $('rule-delay').value = rule && rule.delayMs ? rule.delayMs : 250;
  $('rule-limit').value = rule ? rule.limit : 0;
  syncActionFields();
}

function syncActionFields() {
  const action = $('rule-action').value;
  $('wrap-replace').classList.toggle('hidden', action !== 'modify');
  $('wrap-delay').classList.toggle('hidden', action !== 'delay');
}

$('rule-action').addEventListener('change', syncActionFields);

el.ruleForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const idRaw = $('rule-id').value;
  await saveRule({
    id: idRaw ? Number(idRaw) : 0,
    name: $('rule-name').value,
    enabled: true,
    direction: $('rule-direction').value,
    action: $('rule-action').value,
    target: $('rule-target').value,
    pattern: $('rule-pattern').value,
    replace: $('rule-replace').value,
    delayMs: Number($('rule-delay').value) || 0,
    limit: Number($('rule-limit').value) || 0,
  });
});

async function saveRule(rule) {
  try {
    await api('api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    el.ruleForm.classList.add('hidden');
    await loadRules();
  } catch (err) {
    const box = $('rule-error');
    box.textContent = err.message;
    box.classList.remove('hidden');
  }
}
