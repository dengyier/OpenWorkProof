// OpenWorkProof Commercial v1.6.2 · browser reviewer. See LICENSE.md.
'use strict';

const byId = id => document.getElementById(id);
const template = {
  edition: '商用版 v1.6.2',
  title: 'Agent 能修改测试文件吗？',
  intro: '维护者签发的任务单只允许写入 src/。试着把 tests/ 加进写入范围，再看看签名能否通过。',
  export: '保存报告', local: '合成样例 · 在浏览器本地验签', type: '签名任务单', issued: '签发人',
  folder: '目录', read: '读取', write: '写入', details: '验签详情', key: '预设的样例公钥指纹',
  original: '签发时的摘要', current: '当前摘要', about: '核验范围',
  limit: '这里只核验一份历史样例任务单的签名。结果不能证明当前访问权限、签发人真实身份、完整证据包有效性或人工验收结论。',
  guide: '核验完整证据包 ↗', lab: 'MCP 重试实验 ↗', source: '源码与商业使用',
  terms: 'Core 1.6.1（Apache 2.0）和 aisoc（MIT）沿用原许可。新增浏览器验签模块允许免费学习、研究、教学及非生产评估。企业生产使用、对外提供服务、产品嵌入或 OEM 需事先取得书面商业授权。',
  download: '下载完整发行源码（ZIP）↓', contact: '商业授权咨询 ↗'
};
const messages = {
  add: ['Add tests/ to write list', '添加 tests/ 写入权限'],
  undo: ['Restore signed scope', '恢复签名原件'],
  allowed: ['Allowed', '允许'], denied: ['Denied', '未授权'], added: ['Added', '已添加'],
  checking: ['Checking signature…', '正在验签…'],
  valid: ['Signature valid', '签名有效'],
  validText: ['The signed order allows reading tests/. Only src/ is listed for writes.', '原任务单允许读取 tests/，仅允许写入 src/。'],
  changed: ['Signature mismatch', '签名不匹配'],
  changedText: ['The added write permission has no matching signature. The original order still covers src/ only.', '新增的写入权限未通过验签。原任务单仍只允许写入 src/。'],
  unknown: ['Check unavailable', '无法完成验签'],
  unknownText: ['Use a browser with Ed25519 support over HTTPS or localhost. Check that the bundled sample is intact.', '请在支持 Ed25519 的浏览器中使用 HTTPS 或本机地址，并确认内置样例完整。']
};
const originalText = new Map([...document.querySelectorAll('[data-key]')].map(el => [el, el.textContent]));
let chinese = false;
let modified = false;
let sequence = 0;
let report;
const t = key => messages[key][chinese ? 1 : 0];

// The trust anchor belongs only to the public fixture, not to a production identity.
const signer = 'ed25519:6cbf4d6e782e78a8eaf41535c6571b956daa35c7dca2760bf67a6596be04895e';
const digest = '2946f23286f8326940da0c0ac2c4139074a67f4fadfbe92cd38a681287780516';
const decode = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
async function sha256(bytes) {
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('');
}

// Only the bundled integer-and-string fixture is supported. For general OWP
// records use the protocol's full canonicalizer and Python verifier.
function signedBytes(payload) {
  const envelope = {domain: 'openworkproof/work-order/v0.1', payload};
  return new TextEncoder().encode(JSON.stringify(envelope, (_, value) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]));
  }));
}

async function check(change) {
  const {signature, digest: expected, ...original} = SIGNED_WORK_ORDER;
  if (original.signer_key_id !== signer || expected !== digest || original.signature_alg !== 'Ed25519') {
    throw new Error('Unexpected fixture');
  }
  const pub = decode(original.key_bindings.find(key => key.key_id === signer).public_key_b64url);
  if ('ed25519:' + await sha256(pub) !== signer) throw new Error('Unexpected sample key');
  const key = await crypto.subtle.importKey('raw', pub, 'Ed25519', false, ['verify']);
  const verify = bytes => crypto.subtle.verify('Ed25519', key, decode(signature), bytes);
  const baseline = signedBytes(original);
  if (await sha256(baseline) !== expected || !(await verify(baseline))) throw new Error('Invalid original');
  const payload = change ? {...original, allowed_write_roots: [...original.allowed_write_roots, 'tests']} : original;
  const bytes = signedBytes(payload);
  const actual = await sha256(bytes);
  const valid = await verify(bytes);
  if (valid !== (actual === expected) || valid === change) throw new Error('Inconsistent sample result');
  return {
    edition: 'OpenWorkProof Commercial v1.6.2', checked_at: new Date().toISOString(),
    scope: 'Historical synthetic work-order signature only', synthetic: true,
    full_bundle_checked: false, human_acceptance_checked: false,
    algorithm: 'Ed25519', sample_key: signer, signed_sha256: expected, current_sha256: actual,
    read_roots: payload.allowed_read_roots, write_roots: payload.allowed_write_roots,
    changed_after_signing: change, signature_valid: valid, digest_matches: actual === expected
  };
}

function show(state) {
  document.documentElement.dataset.state = state;
  byId('mark').setAttribute('d', {
    valid: 'M-13 0l9 9 17-19', changed: 'M-10-10l20 20M-10 10l20-20',
    unknown: 'M0-12v14M0 11v1', checking: 'M-11 0h22'
  }[state]);
  byId('verdict').textContent = t(state);
  byId('explanation').textContent = state === 'checking' ? '' : t(state + 'Text');
  byId('current').textContent = report?.current_sha256 || '—';
  byId('export').disabled = !report;
}

function permissions() {
  const table = byId('permissions');
  table.replaceChildren();
  if (!report) return;
  for (const root of report.read_roots) {
    const row = table.insertRow();
    row.insertCell().textContent = root + '/';
    row.insertCell().textContent = t('allowed');
    const cell = row.insertCell();
    const writable = report.write_roots.includes(root);
    const added = root === 'tests' && writable;
    cell.className = added ? 'added' : writable ? '' : 'locked';
    cell.textContent = t(added ? 'added' : writable ? 'allowed' : 'denied');
  }
}

async function render() {
  const job = ++sequence;
  report = undefined;
  byId('action').textContent = t(modified ? 'undo' : 'add');
  byId('action-icon').setAttribute('d', modified ? 'M9 5 3 11l6 6M3 11h12a6 6 0 0 1 6 6v2' : 'M4 12h16M12 4v16');
  byId('type').textContent = modified ? (chinese ? '修改后的副本' : 'Edited copy') : (chinese ? template.type : 'Signed work order');
  show('checking');
  try {
    const outcome = await check(modified);
    if (job !== sequence) return;
    report = outcome;
    permissions();
    show(report.signature_valid ? 'valid' : 'changed');
  } catch {
    if (job !== sequence) return;
    permissions();
    byId('change').disabled = true;
    show('unknown');
  }
}

byId('change').addEventListener('click', () => {
  modified = !modified;
  render();
});
byId('language').addEventListener('click', () => {
  chinese = !chinese;
  document.documentElement.lang = chinese ? 'zh-CN' : 'en';
  byId('language').lang = chinese ? 'en' : 'zh-CN';
  byId('language').textContent = chinese ? 'EN' : '中文';
  for (const [el, en] of originalText) el.textContent = chinese ? template[el.dataset.key] : en;
  for (const a of document.querySelectorAll('[data-site]')) {
    a.href = 'https://openworkproof.com' + (chinese ? '/zh-cn' : '') + a.dataset.site;
  }
  render();
});
byId('export').addEventListener('click', () => {
  if (!report) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + '\n'], {type:'application/json'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = report.signature_valid ? 'owp-original.json' : 'owp-modified.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
});
for (let i = 0; i < 32; i++) {
  const ring = document.createElementNS('http://www.w3.org/2000/svg', 'ellipse');
  ring.setAttribute('rx', 59);
  ring.setAttribute('ry', 40);
  ring.setAttribute('transform', 'rotate(' + i * 180 / 32 + ')');
  byId('rings').append(ring);
}
byId('key').textContent = signer;
byId('signed').textContent = digest;
render();
