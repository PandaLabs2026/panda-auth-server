import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const [gatewayPort, pin, platformSubject, loginMode, journeyMode] = process.argv.slice(2);
const emailOnly = loginMode === 'email';
const totpChange = ['public-totp-password', 'public-totp-email'].includes(journeyMode);
const registerSecurity = journeyMode === 'public-rotation-lost' || journeyMode === 'public-rotation' || totpChange || ['public-security', 'public-security-zh', 'public-credentials', 'public-recovery'].includes(journeyMode);
const recoveryPeer = ['recovery-peer', 'rotation-peer'].includes(journeyMode);
const salesDecision = ['sales-administrator', 'sales-administrator-decline'].includes(journeyMode);
const hostedSecurity = recoveryPeer || registerSecurity || journeyMode === 'hosted-security' || salesDecision;
const entryJourney = journeyMode.startsWith('bamboo-');
const productJourney = entryJourney || ['exit-account', 'exit-oasis', 'exit-bamboo'].includes(journeyMode);
const deviceJourney = ['devices', 'devices-menu', 'devices-sign-out', 'devices-second', 'devices-middle', 'devices-all'].includes(journeyMode);
const chinese = journeyMode === 'public-security-zh';
const inlineRoles = ['roles-inline', 'roles-expired', 'roles-defer'].includes(journeyMode);
const selfCloud = journeyMode === 'self-cloud';
const publicRoles = selfCloud || inlineRoles || journeyMode === 'roles-account' || journeyMode === 'roles-issuer';
const orderRead = ['orders-identity', 'orders-business'].includes(journeyMode);
const dualAdmission = orderRead || ['dual-identity', 'dual-business'].includes(journeyMode);
const identityJourney = dualAdmission || publicRoles || ['admin-tabs', 'user-list', 'user-search', 'pending-user', 'identity-grant', 'made-grant', 'cloud-grant', 'grant-migration', 'single-admin', 'identity-admin', 'personal-first'].includes(journeyMode);
const operatorLogin = emailOnly ? 'security-admin@example.test' : 'security-admin';
const registrationEmail = 'account-browser-joint@example.test';
const registrationPassword = 'Fixture!BrowserAccount1234';
const chrome = process.env.PANDA_ACCOUNT_TEST_CHROMIUM;
assert(chrome && /^\d+$/.test(gatewayPort) && pin, 'Supply isolated Chromium, gateway and certificate pin');
const fixture = await mkdtemp(join(tmpdir(), 'account-browser-joint-'));
const browser = spawn(chrome, [
  // The Sales workbench exposes its sidebar account menu in desktop view.
  ...(productJourney || ['oasis-first', 'account-oasis'].includes(journeyMode) ? ['--window-size=1366,920'] : []),
  '--headless', '--no-sandbox', '--disable-gpu', '--no-first-run', '--disable-background-networking',
  '--no-proxy-server', '--proxy-server=direct://', `--user-data-dir=${fixture}`, '--remote-debugging-port=0',
  `--host-resolver-rules=MAP auth.pandacloud.cc 127.0.0.1:${gatewayPort}, MAP account.pandacloud.cc 127.0.0.1:${gatewayPort}, MAP oasis.pandacloud.cc 127.0.0.1:${gatewayPort}, ${productJourney ? 'MAP bamboo.pandacloud.cc 127.0.0.1:' + gatewayPort + ', ' : ''}MAP * ~NOTFOUND`,
  `--ignore-certificate-errors-spki-list=${pin}`, 'about:blank',
], { stdio: 'ignore', env: Object.fromEntries(Object.entries(process.env)
  .filter(([name]) => !/^(?:https?_proxy|all_proxy|no_proxy)$/i.test(name))) });
let socket;
let sequence = 0;
const network = [];
const deviceWrites = [];
const issuer = 'https://auth.pandacloud.cc';
const origin = 'https://account.pandacloud.cc';

async function waitFor(probe, detail, attempts = journeyMode === 'organizations' ? 260 : 100) {
  for (let attempt = 0; attempt < attempts; ++attempt) {
    const result = await probe();
    if (result) return result;
    await sleep(150);
  }
  let page;
  try { page = await evaluate('[location.origin, location.pathname, innerWidth, document.title]'); } catch { page = undefined; }
  throw new Error(`Timed out at ${detail}; browser page ${JSON.stringify(page)}`);
}

let activeTab;
async function command(method, params = {}) {
  const id = ++sequence;
  return new Promise((resolve, reject) => {
    function closed() {
      reject(new Error('DevTools disconnected during ' + method));
    }
    socket.addEventListener('close', closed, { once: true });
    function receive(event) {
      const item = JSON.parse(event.data);
      if (item.id !== id) return;
      socket.removeEventListener('message', receive);
      socket.removeEventListener('close', closed);
      if (item.error) reject(new Error(item.error.message));
      else resolve(item.result);
    }
    socket.addEventListener('message', receive);
    socket.send(JSON.stringify({ id, method, params, sessionId: activeTab }));
  });
}

async function evaluate(expression) {
  const evaluation = await command('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  return evaluation.exceptionDetails ? undefined : evaluation.result.value;
}

async function navigate(path) {
  await command('Page.navigate', { url: origin + path });
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && document.readyState !== "loading"`), path);
}

async function visible(selector) {
  await waitFor(() => evaluate(`!!document.querySelector(${JSON.stringify(selector)})`), selector);
}

async function fill(selector, value) {
  await visible(selector);
  await evaluate(`(() => {
    const input = document.querySelector(${JSON.stringify(selector)});
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);
}

async function submit(selector) {
  await visible(selector);
  await evaluate(`document.querySelector(${JSON.stringify(selector)}).closest("form").requestSubmit()`);
}

async function clickLabel(label) {
  await waitFor(() => evaluate(`(() => {
    const button = [...document.querySelectorAll("button")].find(x => x.textContent.trim() === ${JSON.stringify(label)});
    if (!button || button.disabled) return false;
    if (button.textContent.trim() !== '保存应用草稿') window.confirm = () => true;
    button.click();
    return true;
  })()`), label);
}

async function rendered(text) {
  await waitFor(() => evaluate(`document.body?.innerText.includes(${JSON.stringify(text)})`), text);
}

// Lose just the return confirmation, then exercise real history navigation.
// Record counts only. Tickets, request bodies and cookie values stay out of diagnostics.
async function interruptedReturn(subject, requestStage) {
  const open = chinese ? '打开安全设置' : 'Open security settings';
  const success = chinese ? '已返回账户中心。' : 'Returned to the account center.';
  const succeeded = `document.body.innerText.includes(${JSON.stringify(success)})`;
  let responseStatus;
  let attempts = 0;
  let paused;
  function observe(event) {
    const item = JSON.parse(event.data);
    if (item.method === 'Fetch.requestPaused') {
      paused = item.params.requestId;
      responseStatus = item.params.responseStatusCode;
    }
    if (item.method === 'Network.requestWillBeSent' &&
        item.params.request.url === origin + '/me/api/security/return') attempts++;
  }
  const connection = offline => command('Network.emulateNetworkConditions', {
    offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
  });
  await clickLabel(open);
  await rendered(chinese ? '修改密码' : 'Change password');
  socket.addEventListener('message', observe);
  try {
    await command('Fetch.enable', { patterns: [{ urlPattern: origin + '/me/api/security/return', requestStage }] });
    try {
      await clickLabel(chinese ? '返回账户中心' : 'Return to account center');
      await waitFor(() => paused, 'return confirmation request');
      if (requestStage === 'Response') {
        assert.equal(responseStatus, 204, 'Account accepted the return before the response was lost');
      } else {
        assert.equal(responseStatus, undefined);
      }
      await connection(true);
      await command('Fetch.failRequest', { requestId: paused, errorReason: 'InternetDisconnected' });
      await rendered(chinese ? '未能完成安全设置交接，请重新打开。' : 'The security settings handoff could not be completed.');
      assert.equal(await evaluate("location.pathname === '/me/security' && !location.hash && !navigator.onLine"), true);
      assert.equal(await evaluate(succeeded), false);
    } finally {
      await command('Fetch.disable');
      await connection(false);
    }
    await waitFor(() => evaluate("navigator.onLine && fetch('/me/api/session').then(r => r.ok && r.json()).then(s => s.subject)")
      .then(value => value === subject), 'original session after reconnect');
    await evaluate('history.back()');
    await rendered(chinese ? '安全设置会话已失效。' : 'This security session has expired.');
    assert.equal(await evaluate("location.pathname === '/me/hosted-security' && !location.hash && !document.querySelector('input')"), true);
    const back = 'a[href="/me/security"]';
    assert.equal(await evaluate(`!!document.querySelector('${back}')`), true, 'expired handoff needs a safe return link');
    await evaluate(`document.querySelector('${back}').click()`);
    await rendered(open);
    assert.equal(await evaluate(`location.pathname === '/me/security' && !location.hash && !${succeeded}`), true);
    assert.equal(attempts, 1, 'reconnect or history must not repeat the return');
  } finally {
    socket.removeEventListener('message', observe);
  }
}

async function saveAppDraft(entry) {
  await command('Page.enable');
  let accepted = false;
  const confirm = event => {
    const item = JSON.parse(event.data);
    if (item.method !== 'Page.javascriptDialogOpening') return;
    accepted = item.params.type === 'confirm' && new URL(item.params.url).origin === origin &&
      item.params.message.includes('新入口：' + entry + '\n目标：' + new URL(entry).host + '\n');
    void command('Page.handleJavaScriptDialog', { accept: accepted });
  };
  socket.addEventListener('message', confirm);
  try {
    await clickLabel('保存应用草稿');
    await rendered('草稿已保存，尚未发布。');
    assert(accepted);
  } finally {
    socket.removeEventListener('message', confirm);
  }
}

try {
  const cdp = await waitFor(async () => {
    if (browser.exitCode !== null || browser.signalCode !== null) {
      throw new Error(`Chromium exited before DevTools was ready (${browser.exitCode ?? browser.signalCode})`);
    }
    const ports = await readFile(join(fixture, 'DevToolsActivePort'), 'utf8').catch(() => '');
    return ports.split('\n')[0];
  }, 'Chromium DevTools', process.env.PANDA_ACCOUNT_TEST_STATUS_CONTROL ? 240 : 100);
  const pages = await (await fetch(`http://127.0.0.1:${cdp}/json/list`)).json();
  const page = pages.find(target => target.type === "page" && target.url === "about:blank");
  assert(page, "Expected an isolated blank Chromium page");
  socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });
  socket.addEventListener('message', event => {
    const item = JSON.parse(event.data);
    if (item.method === 'Network.responseReceived') {
      const { url, status } = item.params.response;
      if (selfCloud && url === origin + '/admin/api/identity/actions/csrf') network.push('cloud csrf ' + status);
      if (url === origin + '/me/api/security/return') network.push('security return ' + status);
    }
    if (item.method === 'Network.requestWillBeSent') {
      const url = new URL(item.params.request.url);
      if (journeyMode === 'admin-tabs' && url.href === origin + '/admin/api/session') network.push('admin session started');
      if (item.params.request.method === 'POST' && url.origin === origin &&
          ['/me/api/devices/revoke', '/account/security/mfa/user/devices/revoke-others'].includes(url.pathname))
        deviceWrites.push(url.pathname);
      if (item.params.type === 'Document') network.push(`${item.params.request.method} ${url.origin}${url.pathname} (${url.pathname.length + url.search.length} characters)`);
    }
    if (item.method === 'Network.loadingFailed' && item.params.type === 'Document')
      network.push(item.params.errorText);
  });
  await command('Network.enable');
  if (hostedSecurity || entryJourney) await command('Page.enable');
  if (registerSecurity || recoveryPeer) {
    // Use opposite browser and Account preferences only for the language journeys.
    const explicit = ['public-security', 'public-security-zh', 'recovery-peer'].includes(journeyMode);
    await command('Network.setExtraHTTPHeaders', {
      headers: { 'Accept-Language': explicit === chinese ? 'en-US,zh;q=0.5' : 'zh-CN,en;q=0.5' },
    });
    if (explicit) await command('Network.setCookie', {
      name: 'panda.me.lang', value: chinese ? 'zh-CN' : 'en', url: origin + '/me/', path: '/me',
      secure: true, sameSite: 'Lax',
    });
  }
  const localeKey = hostedSecurity || deviceJourney ? 'panda.me.lang' : 'i18n-locale';
  if (!entryJourney) await command('Page.addScriptToEvaluateOnNewDocument', {
    source: `localStorage.setItem(${JSON.stringify(localeKey)}, "${chinese ? 'zh-CN' : 'en'}")`,
  });
  if (entryJourney) {
    const { bambooEntry } = await import('./bamboo-entry.mjs');
    await bambooEntry({ journeyMode, command, socket, evaluate, visible, waitFor, fill, submit, clickLabel,
      origin, issuer, registrationEmail, registrationPassword });
  } else if (productJourney) {
    await sharedProducts(journeyMode.slice(5));
  } else if (deviceJourney) {
    await deviceSessions();
  } else if (salesDecision) {
    await salesAdministrator(journeyMode === 'sales-administrator-decline');
  } else if (journeyMode === 'account-oasis' || journeyMode === 'oasis-first') {
    await sharedOasis(journeyMode === 'oasis-first');
  } else if (journeyMode === 'drafts') {
    await identityAdmin('/admin');
    await fill('input[name=appId]', 'draft-only');
    await fill('input[name=name]', 'Draft only');
    const entry = 'https://draft.example.test/';
    await fill('input[name=url]', entry);
    await saveAppDraft(entry);
    await navigate('/admin/plans');
    await fill('input[name=version]', '17');
    await fill('input[name=appId]', 'bamboo');
    await fill('input[name=name]', 'Draft plan');
    await clickLabel('保存套餐草稿');
    await rendered('草稿已保存，尚未发布。');
    assert.equal(await evaluate("[...document.querySelectorAll('button')].some(b => b.textContent === '发布')"), false);
  } else if (journeyMode === 'provisioning-read') {
    await identityAdmin('/admin');
    const response = (action, fields = {}, csrf = true) => evaluate(`(async () => {
      const session = await fetch('/admin/api/session').then(r => r.json());
      const body = new URLSearchParams({ action: ${JSON.stringify(action)}, ...${JSON.stringify(fields)} });
      if (${csrf}) body.set(session.csrfName, session.csrfToken);
      const r = await fetch('/admin/api/provisioning', { method: 'POST', body });
      return [r.status, (await r.json().catch(() => ({}))).error ?? null];
    })()`);
    const id = '1447a53b-05e0-4098-b78d-e6507ab3ac99';
    assert.equal((await response('list', {}, false))[0], 400);
    assert.deepEqual(await response('list'), [200, null]);
    assert.deepEqual(await response('detail', { organizationId: id }), [200, null]);
    assert.deepEqual(await response('history', { operationId: id }), [200, null]);
    for (const [action, fields] of [
      ['resolve', { email: 'fixture@example.test' }],
      ['create', { confirmationId: id }],
      ['add', { organizationId: id, confirmationId: id }],
      ['reconcile', { operationId: id }],
    ]) {
      assert.deepEqual(await response(action, fields), [403, 'recent_mfa_required']);
    }
  } else if (journeyMode === 'organizations') {
    await identityAdmin('/admin');
    const appId = 'oasis-sales-workbench';
    const title = 'Oasis Sales Workbench';
    const entry = 'https://oasis.pandacloud.cc/sales-workbench/';
    await fill('input[name=appId]', appId);
    await fill('input[name=name]', title);
    await fill('input[name=url]', entry);
    await saveAppDraft(entry);
    const row = status => `[...document.querySelectorAll('tbody tr')].find(tr =>
      ${JSON.stringify([appId, title, entry, status])}.every((value, i) => tr.cells[i]?.textContent === value))`;
    await waitFor(() => evaluate(`!!(${row('草稿')}?.querySelector('button:not(:disabled)'))`), 'Sales draft');
    await evaluate(`${row('草稿')}.querySelector('button').click()`);
    await waitFor(() => evaluate(`!!(${row('已上架')})`), 'Sales listing');
    await navigate('/admin/organizations');
    for (const name of ['alpha', 'bravo', 'charlie']) {
      await clickLabel('新建组织');
      await fill('input[maxlength="200"]', 'Fixture ' + name);
      assert(await evaluate(`(() => {
        const field = document.querySelector('select');
        field.value = 'oasis-sales-workbench';
        field.dispatchEvent(new Event('change', { bubbles: true }));
        return field.value === 'oasis-sales-workbench';
      })()`));
      await fill('input[type=email]', name === 'alpha' ? 'alpha@example.test' : 'security-admin@example.test');
      await clickLabel('查找账号');
      await clickLabel('核对开通信息');
      await clickLabel('确认开通');
      await waitFor(() => evaluate('document.body.innerText.includes("已开通") || document.body.innerText.includes("待对账")'), 'opening receipt');
      const pending = await evaluate('document.body.innerText.includes("待对账")');
      if (name === 'alpha') assert(pending, 'first activation must fail before reconciliation');
      if (pending) {
        const operation = await evaluate('document.body.innerText.match(/操作号 ([a-f0-9-]{36})/)?.[1]');
        assert(operation);
        await clickLabel('核对并重试');
        await rendered('已开通');
        await rendered(operation);
      }
      await clickLabel('开通记录');
      await rendered(platformSubject);
    }
  } else if (identityJourney) {
    // The identity assertions use text and controls, not the appearance of web fonts.
    await command('Network.setBlockedURLs', { urls: ['*.woff2'] });
    await identityAdmin();
  } else if (platformSubject) {
    const localSecurity = hostedSecurity && emailOnly;
    const loginOrigin = localSecurity ? origin : issuer;
    const loginPath = localSecurity ? '/login' : '/account/login';
    const destination = hostedSecurity ? '/me/security' : '/me/my-apps';
    let expectedSubject = platformSubject;
    let password;
    if (registerSecurity) {
      expectedSubject = await registerAccount(origin);
      assert.notEqual(expectedSubject, platformSubject);
      password = registrationPassword;
      await navigate('/me/security');
    } else if (recoveryPeer) {
      expectedSubject = process.env.RECOVERY_SUBJECT;
      assert(expectedSubject);
      await navigate('/me/login?continue=1&returnUrl=%2Fme%2Fsecurity');
      await login(registrationEmail, registrationPassword);
      await waitFor(() => evaluate(`location.pathname === '/me/security' &&
        fetch('/me/api/session').then(r => r.ok && r.json()).then(s => s.subject === ${JSON.stringify(expectedSubject)})`),
        'second browser signed in as the registered subject');
    } else {
      await command('Page.navigate', { url: origin + '/me/login?continue=1&returnUrl=' + encodeURIComponent(destination) });
      await waitFor(() => evaluate(`location.origin === ${JSON.stringify(loginOrigin)} &&
        location.pathname === ${JSON.stringify(loginPath)} && new URLSearchParams(location.search).has("continuation")`), 'unified public sign-in');
      password = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(x => x.password)');
      assert(password, 'Platform fixture credentials are missing');
      await login(operatorLogin, password);
      await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === ${JSON.stringify(destination)} &&
        fetch("/me/api/session").then(r => r.ok && r.json()).then(x => x.subject === ${JSON.stringify(platformSubject)})`),
        'PandaAccount session with the original platform subject');
    }
    if (journeyMode === 'public-rotation-lost') {
      await clickLabel('Open security settings');
      await clickLabel('Change password');
      await fill('#change-email-password', registrationPassword);
      await fill('#new-password', registrationPassword + 'New7');
      await evaluate(`(() => {
        const send = window.fetch.bind(window);
        window.changePosts = 0;
        window.renewalPosts = 0;
        window.fetch = async (input, init) => {
          const path = new URL(input.url ?? input, location.href).pathname;
          if (path === '/me/security/renew-password') window.renewalPosts++;
          const response = await send(input, init);
          if (path.endsWith('/credentials/change-password') && init?.method === 'POST' && response.status === 200) {
            window.changePosts++;
            throw new TypeError('Fixture discarded response');
          }
          return response;
        };
      })()`);
      await clickLabel('Save new password');
      await rendered('The password change could not be confirmed. Please sign in again.');
      assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 401);
      assert.equal(await evaluate('window.changePosts === 1 && window.renewalPosts === 0'), true);
      assert.equal(await evaluate("document.querySelectorAll('input[type=password]').length"), 0);
    } else if (journeyMode === 'public-rotation') {
      assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 200);
      await runOtherBrowser('rotation-peer', { ...process.env, RECOVERY_SUBJECT: expectedSubject });
      assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 401);
      assert.equal(await evaluate('fetch("/me/api/devices").then(r => r.status)'), 401);
    } else if (journeyMode === 'rotation-peer') {
      await clickLabel('Open security settings');
      await clickLabel('Change password');
      assert.equal(await evaluate(`fetch('/me/security/renew-password', {
        method: 'POST', body: new URLSearchParams({state: 'x'.repeat(43)})
      }).then(r => r.status)`), 400);
      await fill('#change-email-password', registrationPassword);
      await fill('#new-password', registrationPassword + 'New7');
      await clickLabel('Save new password');
      await verifyRenewal(expectedSubject);
    } else if (journeyMode === 'public-recovery') {
      assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 200);
      await runOtherBrowser('recovery-peer', { ...process.env, RECOVERY_SUBJECT: expectedSubject });
      assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 401);
      assert.equal(await evaluate('fetch("/me/api/devices").then(r => r.status)'), 401);
    } else if (recoveryPeer) {
      await recoverPassword(expectedSubject);
    } else if (journeyMode === 'public-credentials') {
      await credentials(expectedSubject);
    } else if (hostedSecurity) {
      if (journeyMode === 'public-security') await interruptedReturn(expectedSubject, 'Request');
      if (journeyMode === 'public-security-zh') await interruptedReturn(expectedSubject, 'Response');
      await clickLabel(chinese ? '打开安全设置' : 'Open security settings');
      await waitFor(() => evaluate(`location.origin === ${JSON.stringify(loginOrigin)} &&
        location.pathname === ${JSON.stringify(localSecurity ? '/me/hosted-security' : '/public/me/hosted-security')} && location.hash === ""`), 'issuer-hosted security page');
      assert.equal(await evaluate('fetch("/account/security/mfa/user/session").then(r => r.status)'), 401);
      const handoff = async () => (await command('Network.getCookies', { urls: [origin + '/'] }))
        .cookies.filter(cookie => cookie.name === '__Host-PandaSecurityHandoff');
      const pending = await handoff();
      assert.equal(pending.length, 1);
      assert(pending[0].secure && pending[0].httpOnly && pending[0].sameSite === 'Lax' &&
        pending[0].domain === 'account.pandacloud.cc' && pending[0].path === '/');
      await rendered(chinese ? '修改密码' : 'Change password');
      if (localSecurity) {
        await clickLabel(chinese ? '开始配置 TOTP' : 'Set up TOTP');
        await visible('#setup-password');
        const verifyPassword = chinese ? '验证并显示二维码' : 'Verify and show QR code';
        assert.equal(await evaluate("document.querySelector('code.break-all') === null"), true);
        if (journeyMode === 'public-security') {
          await fill('#setup-password', 'incorrect');
          await clickLabel(verifyPassword);
          await rendered('Enter your current password to set up the authenticator.');
          assert.equal(await evaluate("!document.querySelector('#setup-password').value && !document.querySelector('code.break-all')"), true);
        }
        await fill('#setup-password', password);
        await clickLabel(verifyPassword);
        await visible('#totp-code');
        // Keep this disposable fixture's enrollment material inside its isolated browser.
        assert.equal(await evaluate(`(async () => {
          if (location.origin !== 'https://account.pandacloud.cc' ||
              location.pathname !== '/me/hosted-security') return false;
          const secret = document.querySelector('code.break-all')?.textContent;
          if (!/^[A-Z2-7]+$/.test(secret ?? '')) return false;
          const bits = Array.from(secret, c =>
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
          const bytes = Uint8Array.from(bits.match(/.{8}/g), b => parseInt(b, 2));
          const key = await crypto.subtle.importKey('raw', bytes, {name:'HMAC', hash:'SHA-1'}, false, ['sign']);
          window.fillFixtureOtp = async selector => {
            const counter = new DataView(new ArrayBuffer(8));
            counter.setBigUint64(0, BigInt(Math.floor(Date.now() / 30000)));
            const mac = new DataView(await crypto.subtle.sign('HMAC', key, counter.buffer));
            const code = (mac.getUint32(mac.getUint8(19) & 15) & 0x7fffffff) % 1000000;
            const field = document.querySelector(selector);
            Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, String(code).padStart(6, '0'));
            field.dispatchEvent(new Event('input', { bubbles: true }));
          };
          await window.fillFixtureOtp('#totp-code');
          window.usedEnrollmentCode = document.querySelector('#totp-code').value;
          return true;
        })()`), true);
        if (journeyMode === 'public-security') {
          await evaluate(`(() => {
            const send = window.fetch.bind(window);
            window.fetch = async (input, init) => {
              if (String(input).endsWith('/totp/confirm')) {
                const body = JSON.parse(init.body);
                if (!body.enrollmentProof) throw new Error('Missing fixture binding');
                delete body.enrollmentProof;
                window.fetch = send;
                const response = await send(input, {...init, body: JSON.stringify(body)});
                window.missingBindingStatus = response.status;
                return response;
              }
              return send(input, init);
            };
          })()`);
          await clickLabel('Confirm TOTP');
          await waitFor(() => evaluate("window.missingBindingStatus === 403"), 'reject confirmation without the enrollment proof');
          await rendered('Authenticator setup was not authorized. Cancel setup and verify your identity again.');
          await evaluate("window.fillFixtureOtp('#totp-code')");
        }
        await clickLabel(chinese ? '确认 TOTP' : 'Confirm TOTP');
        await rendered(chinese ? '已启用：1 个 TOTP' : 'Enabled: 1 TOTP');
        if (totpChange) {
          await changeWithTotp(journeyMode === 'public-totp-email', expectedSubject);
        } else {
          await clickLabel(chinese ? '生成新恢复码' : 'Generate new recovery codes');
          await visible('#grant-totp-code');
          await fill('#grant-password', password);
          // A fresh TOTP window is required after enrollment.
          await sleep(32000 - Date.now() % 30000);
          await evaluate("window.fillFixtureOtp('#grant-totp-code').then(() => delete window.fillFixtureOtp)");
          await clickLabel(chinese ? '验证并继续' : 'Verify and continue');
          await rendered(chinese ? '10 个未用恢复码' : '10 unused recovery code(s)');
          assert.equal(await evaluate("new Set(Array.from(document.querySelectorAll('div.grid.font-mono > span'), x => x.textContent)).size"), 10);
          await clickLabel(chinese ? '已保存恢复码' : "I've saved the recovery codes");
          await waitFor(() => evaluate("document.querySelectorAll('div.grid.font-mono > span').length === 0"), 'codes hidden');
        }
      }
      if (!totpChange) {
        await clickLabel(chinese ? '返回账户中心' : 'Return to account center');
        await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === "/me/security" &&
          fetch("/me/api/session").then(r => r.ok && r.json()).then(x => x.subject === ${JSON.stringify(expectedSubject)})`),
          'return to the original account session');
        await waitFor(() => evaluate("location.hash === ''"), 'return fragment cleared');
        await waitFor(async () => (await handoff()).length === 0, 'handoff cookie deleted');
        assert.equal(network.filter(line => line === 'security return 204').length, 1);
        await rendered(chinese ? '已返回账户中心。' : 'Returned to the account center.');
        assert.equal(await evaluate('document.documentElement.lang'), chinese ? 'zh-CN' : 'en');
        assert.equal(await evaluate('location.hash'), '');
        console.log('Hosted security accepted the live Auth session and returned to the original Account session.');
      }
    } else {
      const catalogue = await evaluate('fetch("/me/api/my-apps").then(r => r.ok && r.json())');
      assert(catalogue?.apps?.some(app => app.id === 'bamboo'), 'Authenticated account catalogue did not include Bamboo');
    }
    const { cookies } = await command('Network.getCookies', { urls: [loginOrigin + '/connect/authorize'] });
    if (localSecurity) {
      assert(cookies.every(cookie => cookie.domain === 'account.pandacloud.cc'));
      const other = await command('Network.getCookies', { urls: [issuer + '/connect/authorize'] });
      assert(!other.cookies.some(cookie => cookie.name.startsWith('PandaAuth.')));
    }
    assert.equal(cookies.some(cookie => cookie.name === 'PandaAuth.PublicLogin.v1'), journeyMode !== 'public-totp-email');
    assert(!cookies.some(cookie => cookie.name === 'PandaAuth.Login.v2'));
  } else {
    await registerAndSubscribe();
  }
} catch (error) {
  if (entryJourney) {
    // No request target, form data or raw browser diagnostics on this lane.
    console.error("Bamboo browser assertion failed");
    process.exitCode = 1;
  } else {
    console.error(network.join("\n"));
    throw error;
  }
} finally {
  socket?.close();
  await new Promise(resolve => {
    if (browser.exitCode !== null || browser.signalCode !== null) resolve();
    else { browser.once('exit', resolve); browser.kill(); }
  });
  await rm(fixture, { recursive: true, force: true, maxRetries: 4 });
}

function runOtherBrowser(mode, env = process.env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...process.argv.slice(1, -1), mode], { stdio: 'inherit', env });
    child.once('error', reject);
    child.once('exit', code => code === 0 ? resolve() : reject(new Error(`Other browser failed during ${mode}`)));
  });
}

async function deviceSessions() {
  await command('Page.navigate', { url: origin + '/me/login?continue=1&returnUrl=%2Fme%2Fdevices' });
  await waitFor(() => evaluate('location.pathname === "/login"'), 'Account login');
  const password = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(x => x.password)');
  await login(operatorLogin, password);
  await waitFor(() => evaluate('location.pathname === "/me/devices"'), 'device directory');
  await rendered('Current session');
  await rendered('Last authentication check');
  await rendered('Linux · Chrome');
  await evaluate('document.querySelector("details summary").click()');
  await waitFor(() => evaluate('(() => { const times = [...document.querySelectorAll("time[datetime]")].map(t => Date.parse(t.dateTime)); return times.length >= 2 && times[0] >= times[1]; })()'), 'validated after login');
  const session = () => evaluate('fetch("/me/api/session").then(r => r.status)');
  assert.equal(await session(), 200);
  if (journeyMode === 'devices-menu') {
    await signOutFromMenu(true);
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/me/signed-out'`),
      'Account signed-out page');
    assert.equal(await session(), 401);
    await navigate('/me/login?continue=1&returnUrl=%2Fme%2Fdevices');
    await waitFor(() => evaluate('location.pathname === "/login"'), 'explicit login after menu logout');
    await login(operatorLogin, password);
    await waitFor(() => evaluate(`location.pathname === '/me/devices' &&
      fetch('/me/api/session').then(r => r.ok && r.json()).then(s => s.subject === ${JSON.stringify(platformSubject)})`),
      'same subject after explicit device login');
    return;
  }
  if (journeyMode === 'devices-sign-out') {
    await logoutPublic();
    assert.equal(await session(), 401);
    return;
  }
  // Each child signs in with a fresh Chromium profile. No session cookies are copied.
  if (journeyMode === 'devices-all' || journeyMode === 'devices-second') {
    const bulk = journeyMode === 'devices-all';
    await waitFor(() => evaluate(`[...document.querySelectorAll('button')].filter(
      button => button.textContent.trim() === 'Sign out this session').length === ${bulk ? 2 : 1}`), 'other devices listed');
    await clickLabel(bulk ? 'Sign out other devices' : 'Sign out this session');
    await clickLabel('Confirm sign-out');
    if (bulk) {
      await visible('input[name=password]');
      assert.equal(await evaluate('location.origin + location.pathname'), origin + '/me/hosted-security');
      assert.equal(await evaluate('location.hash'), '');
      await fill('input[name=password]', password);
      await clickLabel('Confirm sign-out');
      await rendered('Signed out of other devices.');
      assert.deepEqual(deviceWrites, Array(2).fill('/account/security/mfa/user/devices/revoke-others'));
      await evaluate(`[...document.links].find(link => link.textContent.trim() === 'Return to account center' &&
        link.origin === location.origin && link.pathname === '/me/security').click()`);
      await rendered('Returned to the account center.');
      assert.equal(await evaluate('location.hash'), '');
      const { cookies } = await command('Network.getCookies', { urls: [origin + '/'] });
      assert(!cookies.some(cookie => cookie.name === '__Host-PandaSecurityHandoff'));
      await navigate('/me/devices');
    }
    await waitFor(() => evaluate('!document.body.innerText.includes("Sign out this session") && document.body.innerText.includes("Current session")'), 'only current session remains');
    assert.equal(await session(), 200);
    if (bulk) return;
    assert.deepEqual(deviceWrites, ['/me/api/devices/revoke']);
    await runOtherBrowser('devices-middle');
  } else if (journeyMode === 'devices-middle') {
    await runOtherBrowser('devices-all');
  } else {
    await runOtherBrowser('devices-sign-out');
    assert.equal(await session(), 200, 'Ordinary logout must preserve another device');
    assert.equal(await evaluate(`(async () => {
      const { subject } = await fetch('/me/api/session').then(r => r.json());
      return fetch('/me/api/devices', { headers: { 'X-Expected-Subject': subject } }).then(r => r.status);
    })()`), 200);

    await runOtherBrowser('devices-second');
  }
  assert.equal(await session(), 401);
  assert.equal(await evaluate('fetch("/me/api/devices").then(r => r.status)'), 401);
}

async function signOutFromMenu(account, profile = 'https://account.pandacloud.cc/me/profile') {
  const trigger = account ? 'button.account-avatar' : '[data-slot="sidebar-footer"] button';
  await visible(trigger);
  await evaluate(`document.querySelector(${JSON.stringify(trigger)})
    .dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))`);
  if (!account) await visible(`a[href="${profile}"][target="_blank"]`);
  await waitFor(() => evaluate(`(() => {
    const logout = [...document.querySelectorAll('[role="menuitem"]')].find(item =>
      /退出登录|log out|sign out/i.test(item.textContent));
    if (!logout) return false;
    logout.click();
    return true;
  })()`), 'account menu logout');
}

async function withIndependentProfile(logout) {
  const peer = spawn(process.execPath, process.argv.slice(1), { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
  const done = new Promise((resolve, reject) => {
    peer.once('error', reject);
    peer.once('exit', resolve);
  });
  try {
    const ready = new Promise(resolve => peer.once('message', resolve));
    assert.equal(await Promise.race([ready, done]), 'ready');
    await logout();
    peer.send('verify');
    assert.equal(await done, 0, 'Independent profile must retain access to all three products');
  } finally {
    if (peer.connected) peer.disconnect();
    await done;
  }
}

async function sharedProducts(exit) {
  const products = {
    account: [origin, '/me/login?continue=1&returnUrl=%2Fme%2Fsecurity', '/me/api/session', 'button.account-avatar'],
    oasis: ['https://oasis.pandacloud.cc', '/api/v1/auth/oidc/challenge', '/api/v1/auth/me', '[data-slot="sidebar-footer"] button'],
    bamboo: ['https://bamboo.pandacloud.cc', '/account/login', '/api/internet/session', '[data-slot="sidebar-footer"] button'],
  };
  const tabs = new Map([['account', undefined]]);
  const go = name => command('Page.navigate', { url: products[name][0] + products[name][1] });
  const select = async name => {
    activeTab = tabs.get(name);
    await command('Page.bringToFront');
  };
  const verify = async (name, active) => {
    const [base, , path] = products[name];
    const test = !active ? 'r.status === 401' : name === 'oasis' ? 'r.ok' :
      'r.ok && r.json().then(x => x.subject === ' + JSON.stringify(platformSubject) + ')';
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(base)} &&
      fetch(${JSON.stringify(path)}, {cache: 'no-store'}).then(r => ${test})`), name + (active ? ' authenticated' : ' revoked'));
  };
  await go('account');
  await waitFor(() => evaluate('location.pathname === "/login"'), 'explicit Account login');
  const password = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(x => x.password)');
  await login(operatorLogin, password);
  await verify('account', true);
  await visible(products.account[3]);
  for (const name of ['oasis', 'bamboo']) {
    const { targetId } = await command('Target.createTarget', { url: 'about:blank' });
    const attached = await command('Target.attachToTarget', { targetId, flatten: true });
    tabs.set(name, attached.sessionId);
    await select(name);
    await command('Network.enable');
    await go(name);
    await verify(name, true);
    if (name === 'bamboo') {
      const needsOpening = await evaluate('fetch("/api/internet/session").then(r => r.json()).then(x => x.needsOpening)');
      if (needsOpening) await clickLabel('创建个人空间');
    }
    await visible(products[name][3]);
  }
  assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/login')).length, 1);
  if (process.send) {
    // A fresh profile has its own cookies. IPC carries only synchronization signals.
    const check = new Promise(resolve => {
      process.once('message', resolve);
      process.once('disconnect', () => resolve('cancel'));
    });
    process.send('ready');
    assert.equal(await check, 'verify');
    for (const name of tabs.keys()) {
      await select(name);
      await verify(name, true);
      await visible(products[name][3]);
    }
    assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/login')).length, 1);
    process.disconnect();
    return;
  }
  await withIndependentProfile(async () => {
    await select(exit);
    await visible(products[exit][3]);
    if (exit === 'bamboo') {
      await signOutFromMenu(false);
      await rendered('已退出登录');
    } else {
      await signOutFromMenu(exit === 'account');
      if (exit === 'oasis') {
        await rendered('退出未完成');
        assert.equal(await evaluate("sessionStorage.getItem('oasis-sales-workbench.logout-pending')"), '1');
        await clickLabel('重试退出');
      }
      const destination = products[exit][0] + (exit === 'account' ? '/me/signed-out' : '/');
      await waitFor(() => evaluate(`location.origin + location.pathname === ${JSON.stringify(destination)}`), 'logout return');
    }
    await verify(exit, false);
    if (exit === 'oasis') {
      await waitFor(() => evaluate(`sessionStorage.getItem('oasis-sales-workbench.signed-out') === '1' &&
        !sessionStorage.getItem('oasis-sales-workbench.logout-pending')`), 'confirmed Sales sign-out');
      assert.equal(await evaluate(`fetch('/', { cache: 'no-store' }).then(r => r.text())
        .then(html => html.includes('/marketing/confirmed-logout.js'))`), false);
    }
    for (const name of tabs.keys()) {
      if (name === exit) continue;
      activeTab = tabs.get(name);
      assert.equal(await evaluate('document.visibilityState'), 'hidden');
      await verify(name, false);
      await select(name);
      await waitFor(() => evaluate(`document.visibilityState === 'visible' &&
        !document.querySelector(${JSON.stringify(products[name][3])})`), name + ' protected menu removed');
    }
    assert(!network.some(x => x.startsWith('GET ' + issuer + '/connect/')));
  });
  await select('account');
  await go('account');
  await waitFor(() => evaluate('location.pathname === "/login"'), 'explicit login after product logout');
  await login(operatorLogin, password);
  await verify('account', true);
  for (const name of ['oasis', 'bamboo']) {
    await select(name);
    if (name === 'oasis' && exit === 'oasis') {
      await visible('a.marketing-nav-login[href="/login"]');
      assert.equal(await evaluate("sessionStorage.getItem('oasis-sales-workbench.signed-out')"), '1');
      const point = await evaluate(`(() => {
        const rect = document.querySelector('a.marketing-nav-login').getBoundingClientRect();
        return {x: rect.x + rect.width / 2, y: rect.y + rect.height / 2};
      })()`);
      for (const type of ['mousePressed', 'mouseReleased'])
        await command('Input.dispatchMouseEvent', { type, ...point, button: 'left', clickCount: 1 });
    } else {
      await go(name);
    }
    await verify(name, true);
    await waitFor(() => evaluate(`!!document.querySelector(${JSON.stringify(products[name][3])}) ||
      document.body.innerText.includes('退出结果未获确认')`), name + ' workbench after sign-in');
    assert.equal(await evaluate("document.body.innerText.includes('退出结果未获确认')"), false,
      name + ' still shows pending logout after successful sign-in');
    await visible(products[name][3]);
  }
  assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/login')).length, 2);
}

async function sharedOasis(oasisFirst) {
  const oasis = 'https://oasis.pandacloud.cc';
  const accountLogin = origin + '/me/login?continue=1&returnUrl=%2Fme%2Fsecurity';
  const oasisLogin = oasis + '/api/v1/auth/oidc/challenge';
  const go = url => command('Page.navigate', { url });
  const session = (product, active) => {
    const base = product ? oasis : origin;
    const endpoint = product ? '/api/v1/auth/me' : '/me/api/session';
    const expected = !active ? 'r.status === 401' : product ? 'r.ok' :
      'r.ok && r.json().then(x => x.subject === ' + JSON.stringify(platformSubject) + ')';
    return waitFor(() => evaluate(`location.origin === ${JSON.stringify(base)} &&
      location.pathname !== '/signin-oidc' &&
      fetch(${JSON.stringify(endpoint)}).then(r => ${expected})`), base + (active ? ' signed in' : ' revoked'));
  };
  await go(oasisFirst ? oasisLogin : accountLogin);
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/login'`), 'email login');
  const password = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(x => x.password)');
  await login(operatorLogin, password);
  await session(oasisFirst, true);
  const originalMenu = oasisFirst ? '[data-slot="sidebar-footer"] button' : 'button.account-avatar';
  await visible(originalMenu);
  // Keep the first application mounted while the second signs out.
  const { targetId } = await command('Target.createTarget', { url: 'about:blank' });
  const attached = await command('Target.attachToTarget', { targetId, flatten: true });
  activeTab = attached.sessionId;
  await command('Network.enable');
  await command('Page.bringToFront');
  await go(oasisFirst ? accountLogin : oasisLogin);
  await session(!oasisFirst, true);
  assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/login')).length, 1);
  assert.equal(network.some(x => x.startsWith('GET ' + issuer + '/connect/authorize')), false);
  await signOutFromMenu(oasisFirst);
  if (oasisFirst) {
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/me/signed-out'`),
      'Me logout return');
    await session(false, false);
  } else {
    await rendered('退出未完成');
    await clickLabel('重试退出');
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(oasis)} && location.pathname === '/'`), 'Oasis logout return');
    await session(true, false);
  }
  assert.equal(network.some(x => x.startsWith('GET ' + issuer + '/connect/logout')), false);
  activeTab = undefined;
  assert.equal(await evaluate('document.visibilityState'), 'hidden', 'Use a full browser with background tabs');
  await session(oasisFirst, false);
  await command('Page.bringToFront');
  await waitFor(() => evaluate(`document.visibilityState === 'visible' &&
    !document.querySelector(${JSON.stringify(originalMenu)})`), 'revoked tab no longer displays the signed-in menu');
  await go(oasisFirst ? oasisLogin : accountLogin);
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/login'`),
    'explicit login required after logout');
  await login(operatorLogin, password);
  await session(oasisFirst, true);
  await visible(originalMenu);
}

async function identityAdmin(users = '/admin/identity/users') {
  const single = journeyMode === 'single-admin';
  const migration = single || journeyMode === 'grant-migration';
  const cloud = journeyMode === 'cloud-grant';
  const made = journeyMode === 'made-grant';
  const identityGrant = journeyMode === 'identity-grant';
  const grantLabel = identityGrant ? '授予身份管理' : single ? '核对并迁移本人权限' : made ? '授予PandaMade 管理台' : cloud ? '授予云控制台' : '授予业务运营';
  const loginOrigin = emailOnly && journeyMode !== 'roles-issuer' ? origin : issuer;
  const personalFirst = journeyMode === 'personal-first';
  const switchAccount = emailOnly && journeyMode === 'identity-admin';
  const personal = origin + '/me/login?continue=1&returnUrl=%2Fme%2Fsecurity';
  const admin = origin + '/admin/challenge?returnUrl=' + encodeURIComponent(users);
  async function submitAcrossReentry(mode, expectedMessage) {
    // Pause only the original final POST. Use the same browser and the real challenge,
    // without copying or injecting either session cookie.
    let paused;
    function observe(event) {
      const item = JSON.parse(event.data);
      if (item.method === 'Fetch.requestPaused') paused = item.params.requestId;
    }
    socket.addEventListener('message', observe);
    try {
      const inFlight = mode === 'during-reentry';
      await command('Fetch.enable', { patterns: [{ urlPattern: origin + '/admin/api/identity/actions/complete' }] });
      await submit('#action-totp');
      await waitFor(() => paused, 'confirmed action before submit');
      if (inFlight) {
        await command('Fetch.continueRequest', { requestId: paused });
        assert.equal(await evaluate("fetch('/__fixture/redemption').then(r => r.status)"), 204);
      }
      const switching = mode === 'switch-login';
      const challenge = admin + (switching ? '&switchAccount=1' : '');
      const changed = await evaluate(`(async () => {
        const session = () => fetch('/admin/api/session').then(r => r.ok && r.json());
        const before = await session();
        const landing = await fetch(${JSON.stringify(challenge)});
        if (!before.sessionStamp || !landing.ok) return false;
        if (${switching}) return new URL(landing.url).pathname === '/login';
        const after = await session();
        return new URL(landing.url).pathname === ${JSON.stringify(users)} && after.email === before.email &&
          !!after.sessionStamp && after.sessionStamp !== before.sessionStamp;
      })()`);
      assert.equal(changed, true, 'real account reentry before completion');
      if (inFlight) assert.equal(await evaluate("fetch('/__fixture/redemption', {method:'POST'}).then(r => r.status)"), 204);
      else await command('Fetch.continueRequest', { requestId: paused });
      await rendered(expectedMessage);
      assert.equal(await evaluate("document.querySelector('main code') === null"), true);
    } finally {
      socket.removeEventListener('message', observe);
      await command('Fetch.disable');
    }
  }
  const personalReady = () => waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
    location.pathname === '/me/security' &&
    fetch('/me/api/session').then(r => r.ok && r.json()).then(x => x.subject === ${JSON.stringify(platformSubject)})`),
    'personal session for the same subject');
  await command('Page.navigate', { url: personalFirst || switchAccount ? personal : admin });
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(loginOrigin)} && location.pathname === ${JSON.stringify(loginOrigin === origin ? '/login' : '/account/login')}`), 'issuer login');
  const password = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(value => value.password)');
  if (switchAccount) {
    await login('browser-role-target@example.test', password);
    await waitFor(() => evaluate(`location.pathname === '/me/security' &&
      fetch('/me/api/session').then(r => r.ok && r.json()).then(x => x.subject && x.subject !== ${JSON.stringify(platformSubject)})`),
      'ordinary personal session');
    await command('Page.navigate', { url: admin + encodeURIComponent('?page=7') });
    const denied = () => waitFor(() => evaluate(`location.pathname === '/admin/login' &&
      new URLSearchParams(location.search).get('status') === 'denied' &&
      document.querySelector('a[href*="switchAccount=1"]') !== null`), 'manual account switch after denial');
    await denied();
    assert.equal(await evaluate("new URLSearchParams(location.search).get('returnUrl')"), users);
    const retry = `Array.from(document.links).find(link => link.href === ${JSON.stringify(admin)})`;
    assert.equal(await evaluate(`Boolean(${retry})`), true);
    // Wait for a new document so the first denial cannot satisfy the retry check.
    const previous = await evaluate('performance.timeOrigin');
    await evaluate(`(${retry}).click()`);
    await waitFor(() => evaluate(`performance.timeOrigin !== ${previous}`), 'retry navigation');
    await denied();
    assert.equal(await evaluate("fetch('/me/api/session').then(r => r.status)"), 200);
    await evaluate(`document.querySelector('a[href*="switchAccount=1"]').click()`);
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/login'`),
      'switch account login');
    assert.equal(await evaluate("fetch('/me/api/session').then(r => r.status)"), 401);
  }
  await login(operatorLogin, password);
  if (!['drafts', 'provisioning-read'].includes(journeyMode)) {
    await visible('input[name=Code]');
    await fill('input[name=Code]', await evaluate('fetch("/__fixture/login-code").then(r => r.json()).then(x => x.code)'));
    await submit('input[name=Code]');
  }
  if (personalFirst) {
    await personalReady();
    await command('Page.navigate', { url: admin });
  }
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === ${JSON.stringify(users)}`), 'Account shell return');
  if (['organizations', 'drafts', 'provisioning-read'].includes(journeyMode)) return;
  if (journeyMode === 'admin-tabs') {
    await waitFor(() => network.includes('admin session started'), 'first tab requested its session');
    const { targetId } = await command('Target.createTarget', { url: origin + users, background: true });
    const secondTab = (await command('Target.attachToTarget', { targetId, flatten: true })).sessionId;
    activeTab = secondTab;
    await command('Runtime.enable');
    await visible('[data-slot="sidebar-footer"] button');
    assert.equal(await evaluate("fetch('/admin/logout', {method: 'POST', redirect: 'manual'}).then(r => r.status)"), 400);
    activeTab = undefined;
    await signOutFromMenu(false, '/me');
    await rendered('已退出管理台');
    assert.equal(await evaluate('location.pathname'), '/admin/login');
    activeTab = secondTab;
    assert.equal(await evaluate("fetch('/admin/api/session').then(r => r.status)"), 401);
    activeTab = undefined;
    return;
  }
  if (emailOnly) {
    const email = await evaluate("fetch('/admin/api/session').then(r => r.json()).then(session => session.email)");
    assert.equal(email, operatorLogin);
  }
  await waitFor(() => evaluate(`(() => {
    if (document.body.innerText.includes('browser-role-target@example.test')) return true;
    const link = [...document.querySelectorAll('a')].find(x => x.textContent.trim() === '继续身份验证');
    if (!link) return false;
    link.click(); return true;
  })()`), 'identity authorization');
  await rendered('browser-role-target@example.test');
  async function reauthenticate() {
    const previous = await evaluate("fetch('/admin/api/session').then(r => r.json()).then(s => s.sessionStamp)");
    await evaluate("document.querySelector('a[href*=\"switchAccount=1\"]').click()");
    await waitFor(() => evaluate("location.pathname === '/login'"), 'forced authentication');
    await login(operatorLogin, password);
    await fill('input[name=Code]', await evaluate('fetch("/__fixture/login-code").then(r => r.json()).then(x => x.code)'));
    await submit('input[name=Code]');
    await waitFor(() => evaluate(`location.pathname === ${JSON.stringify(users)}`), 'return to users');
    await waitFor(() => evaluate(`(() => {
      if (document.body.innerText.includes('browser-role-target@example.test')) return true;
      [...document.links].find(a => a.textContent.trim() === '继续身份验证')?.click();
      return false;
    })()`), 'new workspace after step-up');
    const current = await evaluate("fetch('/admin/api/session').then(r => r.json()).then(s => s.sessionStamp)");
    assert(current && previous && current !== previous, 'expected a new shell session');
  }
  if (journeyMode === 'user-list' || journeyMode === 'user-search') {
    await rendered('当前列表为只读，管理操作尚未开放。');
    assert.equal(await evaluate("[...document.querySelectorAll('th')].some(cell => cell.textContent.trim() === '操作')"), false);
    const usersApi = '/admin/api/identity/users';
    const read = async (filter, path = usersApi) => {
      const headers = filter === null ? {} : { 'X-Panda-User-Filter': filter };
      const [status, cache, applied, total, page] = await evaluate(`fetch(${JSON.stringify(path)}, {
        headers: ${JSON.stringify(headers)}
      }).then(async r => {
        const { total, page } = r.ok ? await r.json() : {};
        return [r.status, r.headers.get('Cache-Control'), r.headers.get('X-Panda-User-Filter'), total, page];
      })`);
      assert.equal(cache, 'no-store');
      if (status === 200) return [status, applied, total, page];
      assert.equal(applied, null);
      return [status];
    };
    const [status, applied, total, page] = await read(null);
    assert.equal(status, 200);
    assert.equal(applied, null);
    assert.equal(page, 1);
    assert(total > 1);
    assert.deepEqual(await read(null, usersApi + '?page=2'), [200, null, total, 2]);
    for (const query of ['?query=test', '?status=Active'])
      assert.deepEqual(await read(null, usersApi + query), [400]);
    if (journeyMode === 'user-list') {
      for (const filter of ['query=test', 'status=Active'])
        assert.deepEqual(await read(filter), [400]);
      return;
    }
    const name = new URLSearchParams({ query: '张+用户 & 测试', status: 'Active' }).toString();
    assert.deepEqual(await read(name), [200, 'applied', 1, 1]);
    assert.deepEqual(await read(name, usersApi + '?page=2'), [200, 'applied', 1, 2]);
    assert.deepEqual(await read('query=BROWSER-ROLE-TARGET%40example.test'), [200, 'applied', 1, 1]);
    assert.deepEqual(await read('status=Frozen'), [200, 'applied', 0, 1]);
    for (const invalid of ['status=invalid', 'query=a&query=b', 'pageSize=1', 'query=%0A', 'query=' + 'a'.repeat(255)])
      assert.deepEqual(await read(invalid), [400]);
    assert.deepEqual(await read(name, '/admin/api/identity/roles'), [400]);
    await fill('input[type=search]', platformSubject);
    await clickLabel('查询');
    await waitFor(() => evaluate("document.querySelectorAll('tbody tr').length === 1 && document.querySelector('tbody').innerText.includes('security-admin@example.test')"), 'exact user ID');
    await fill('input[type=search]', '张+用户 & 测试');
    await clickLabel('查询');
    await rendered('browser-role-target@example.test');
    assert.equal(await evaluate("document.querySelectorAll('tbody tr').length"), 1);
    await clickLabel('清除筛选');
    await waitFor(() => evaluate("document.querySelectorAll('tbody tr').length > 1"), 'unfiltered users');
    return;
  }
  if (journeyMode === 'pending-user') {
    await rendered("新建账号");
    assert.equal(await evaluate("[...document.querySelectorAll('th')].some(cell => cell.textContent.trim() === '操作')"), false);
    const post = extra => evaluate(`(async () => {
      const csrf = (await (await fetch('/admin/api/identity/actions/csrf')).json()).csrf;
      return (await fetch('/admin/api/identity/actions/users', { method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(${extra} ? { RequestVerificationToken: csrf } : {}) },
        body: JSON.stringify({ email: 'new-user@example.test', displayName: null, ...(${extra} ? { grantAdminRole: true } : {}) }) })).status;
    })()`);
    assert.equal(await post(false), 403);
    assert.equal(await post(true), 400);
    await clickLabel('新建账号');
    await fill('#new-user-email', 'new-user@example.test');
    await clickLabel('创建待激活账号');
    await rendered('账号已创建，请由本人通过邮箱激活。');
    await rendered('new-user@example.test');
    await clickLabel('新建账号');
    await fill('#new-user-email', 'expired-session@example.test');
    await clickLabel('创建待激活账号');
    await rendered('需要重新验证身份。');
    return;
  }
  if (dualAdmission) {
    const shell = () => evaluate(`fetch('/admin/api/session').then(r => r.json()).then(
      s => [s.businessWorkspace, s.identityWorkspace, s.sessionStamp])`);
    const status = path => evaluate(`fetch(${JSON.stringify(path)}).then(r => r.status)`);
    const dashboard = '/admin/api/dashboard?subject=fixture-order-owner';
    async function verifyOrder() {
      const result = await evaluate(`(async () => {
        const response = await fetch('${dashboard}', { cache: 'no-store', redirect: 'error' });
        if (!response.ok) return response.status;
        const { permissions, orders } = await response.json();
        return [permissions, orders.map(o => [o.id, o.subject, o.app_id, o.plan_name, o.amount_minor,
          o.canceled_at, o.entitlement_active])];
      })()`);
      assert.deepEqual(result, [['read'], [['1', 'fixture-order-owner', 'bamboo', 'Fixture Read', '0', null, true]]]);
    }
    const initial = await shell();
    assert.deepEqual(initial.slice(0, 2), [true, true]);
    assert.ok(initial[2]);
    assert.equal(await status('/admin/api/identity/users'), 200);
    await command('Page.navigate', { url: personal });
    await personalReady();
    const businessLost = journeyMode === 'dual-business' || journeyMode === 'orders-business';
    if (orderRead) await verifyOrder();
    for (const action of ['withdraw', 'regrant']) {
      assert.equal(await evaluate(`fetch('/__fixture/${action}', { method: 'POST' }).then(r => r.status)`), 204);
      const current = await shell();
      assert.deepEqual(current.slice(0, 2), [!businessLost, businessLost]);
      assert.ok(current[2] === initial[2], 'shell instance must stay unchanged');
      for (const section of ['session', 'users'])
        assert.equal(await status('/admin/api/identity/' + section), businessLost ? 200 : 403, action + ' ' + section);
      if (businessLost) assert.equal(await status(orderRead ? dashboard : '/admin/api/dashboard'), 403);
      else if (orderRead) await verifyOrder();
      await personalReady();
    }
    return;
  }
  if (publicRoles) {
    assert.equal(await evaluate("document.body.innerText.includes('订单与权益')"), false);
    assert.equal(await evaluate("fetch('/admin/api/identity/actions/application-grant', {method:'POST'}).then(r => r.status)"), 404);
    if (selfCloud && process.env.CLOUD_BROWSER_CASE === 'sso-off') {
      await waitFor(() => network.includes('cloud csrf 403'), 'Cloud access rejected before confirmation');
      assert.equal(await evaluate("location.pathname"), users);
      assert.equal(await evaluate("/本人云控制台角色|变更角色/.test(document.body.innerText)"), false);
      return;
    }
    const attempts = journeyMode === 'roles-defer' ? ['cancel', 'continue']
      : journeyMode === 'roles-expired' ? ['expired', 'add', 'remove'] : ['add', 'remove'];
    for (const attempt of attempts) {
      const adding = attempt !== 'remove';
      const target = `[...document.querySelectorAll('tr')].find(x => x.innerText.includes('browser-role-target@example.test'))`;
      if (selfCloud) {
        const label = adding ? '核对授予本人云控制台角色' : '核对撤销本人云控制台角色';
        await rendered(label);
        if (process.env.CLOUD_BROWSER_CASE === 'original') {
          // The filtered row is a different account. Neither role action may inherit that row.
          await fill('input[type=search]', 'browser-role-target@example.test');
          await clickLabel('查询');
          await waitFor(() => evaluate(`document.querySelectorAll('tbody tr').length === 1 &&
            document.querySelector('tbody').innerText.includes('browser-role-target@example.test')`),
          'only the other user is visible');
          assert.equal(await evaluate("document.querySelector('tbody button') === null"), true);
          assert.equal(await evaluate("location.search"), '');
        }
        assert.equal(await evaluate("document.body.innerText.includes('变更角色')"), false);
        assert.equal(await evaluate("fetch('/admin/api/identity/actions/user-roles', {method:'POST'}).then(r => r.status)"), 404);
        await clickLabel(label);
        if (process.env.CLOUD_BROWSER_CASE === 'withdraw-before-prepare') {
          await waitFor(() => evaluate("!document.body.innerText.includes('核对授予本人云控制台角色')"),
            'withdrawn identity grant blocks further Cloud writes');
          if (await evaluate("document.body.innerText.includes('重新核对权限')")) await clickLabel('重新核对权限');
          await rendered('继续身份验证');
          assert.equal(await evaluate("document.querySelector('input[type=search], tbody tr') === null"), true);
          assert.equal(await evaluate('location.hash'), '');
          return;
        }
      } else {
        await waitFor(() => evaluate(`(() => {
          const button = [...(${target}?.querySelectorAll('button') ?? [])].find(x => x.textContent === '变更角色');
          if (!button) return false;
          button.click(); return true;
        })()`), 'open public account roles');
        await visible('input[type=checkbox]');
        const reader = `[...document.querySelectorAll('label')].find(x => x.textContent.trim() === 'reader')?.querySelector('input')`;
        assert.equal(await evaluate(`${reader}?.checked`), !adding);
        await evaluate(`${reader}.click()`);
        if (journeyMode === 'roles-defer') {
          await evaluate(`[...document.querySelectorAll('label')].find(x => x.textContent.trim() === 'admin').querySelector('input').click()`);
          await clickLabel('核对角色变更');
          await rendered('此操作需要在 auth.pandacloud.cc');
          assert.equal(await evaluate('location.origin'), origin);
          assert.equal(await evaluate("document.body.innerText.includes('确认角色变更')"), false);
          if (attempt === 'cancel') {
            await clickLabel('取消');
            await waitFor(() => evaluate("!document.querySelector('#role-editor-title')"), 'cancel hosted preview');
            continue;
          }
        } else if (inlineRoles) {
          await clickLabel('核对角色变更');
          if (attempt === 'expired') {
            await rendered('验证后请重新选择角色');
            assert.equal(await evaluate("document.body.innerText.includes('确认角色变更')"), false);
            await reauthenticate();
            assert.equal(await evaluate("!!document.querySelector('#role-editor-title')"), false);
            continue;
          }
          await rendered(adding ? '授予角色：reader' : '撤销角色：reader');
          assert.equal(await evaluate('location.origin'), origin);
          await clickLabel('确认角色变更');
          await waitFor(() => evaluate(`!document.querySelector('#role-editor-title') &&
            ${target}?.innerText.includes('reader') === ${adding}`), 'inline membership readback');
          assert.equal(await evaluate('location.origin'), origin);
          continue;
        }
        await clickLabel('前往安全确认');
      }
      await waitFor(() => evaluate(`location.origin === ${JSON.stringify(selfCloud ? origin : issuer)} &&
        location.pathname === '/account/security/admin-action' && !location.hash`), 'independent role confirmation');
      assert.equal(await evaluate("document.title"), "Panda Account | Panda Labs");
      if (selfCloud) {
        assert.equal(await evaluate(`!!document.querySelector('.account .brand img[alt="Panda Account"][src="/me/pandaaccount-logo-horizontal.png"]')`), true);
        assert.equal(await evaluate("!!document.querySelector('footer')"), false);
      } else {
        assert.equal(await evaluate("document.querySelector('.account .brand').innerText.trim()"), "Panda Account");
        assert.equal(await evaluate(`!!document.querySelector('footer, [src^="/me/"], [href^="/me/"]')`), false);
      }
      if (journeyMode === 'roles-account' || journeyMode === 'roles-defer') {
        await rendered('无法核验发起操作时的登录会话或权限，本页未提交操作');
        assert.equal(await evaluate("document.querySelector('#action-confirm').hidden"), true);
        return;
      }
      let originalActionId;
      if (selfCloud) {
        await rendered(adding ? '为本人授予云控制台管理员角色' : '撤销本人的云控制台管理员角色');
        await rendered('操作号');
        originalActionId = await evaluate("document.querySelector('#action-target').innerText.trim()");
        assert.match(originalActionId, /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/);
        assert.equal(await evaluate('location.href.includes(' + JSON.stringify(originalActionId) + ')'), false);
        // Only the synthetic action number, never the ticket or the actor.
        console.log('cloud-action=' + originalActionId);
      } else {
        await rendered('变更用户角色');
        await rendered('目标账号 ID');
      }
      await rendered('当前密码和认证器验证码');
      if (!selfCloud) assert.equal(await evaluate("document.querySelector('#action-return').href"), 'https://account.pandacloud.cc/admin/identity/users');
      assert.equal(await evaluate("document.querySelector('#action-details').hidden"), false);
      if (!selfCloud) assert.equal(await evaluate("document.querySelector('#action-roles').textContent"), adding ? 'reader' : '移除全部角色');
      assert.equal(await evaluate("document.querySelector('#action-password').required"), true);
      await fill('#action-totp', await evaluate('fetch("/__fixture/action-code").then(r => r.json()).then(x => x.code)'));
      await fill('#action-password', password);
      if (selfCloud && ['replace-admin', 'switch-login', 'during-reentry'].includes(process.env.CLOUD_BROWSER_CASE)) {
        await submitAcrossReentry(process.env.CLOUD_BROWSER_CASE, '云控制台角色变更结果待核对。请勿重复提交');
        assert.equal(await evaluate('location.hash'), '');
        return;
      }
      await submit('#action-totp');
      if (selfCloud && process.env.CLOUD_BROWSER_CASE !== 'original') {
        const status = process.env.CLOUD_BROWSER_CASE.endsWith('-shell')
          ? '当前会话无法完成这次确认' : '云控制台角色变更结果待核对。请勿重复提交';
        await rendered(status);
        assert.equal(await evaluate('location.pathname'), '/admin/identity/confirm');
        assert.equal(await evaluate('location.hash'), '');
        assert.equal(await evaluate("!!document.querySelector('code')"), false);
        return;
      }
      await rendered(selfCloud ? '本人云控制台角色已变更，请重新登录。' : '角色变更已提交。');
      if (selfCloud) assert.equal(await evaluate("document.querySelector('code').innerText"), originalActionId);
      assert.equal(await evaluate('location.hash'), '');
      await command('Page.navigate', { url: origin + users });
      if (selfCloud) {
        await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
          location.pathname === '/login'`), 'previous session rejected after role change');
        await login(operatorLogin, password);
        await visible('input[name=Code]');
        await fill('input[name=Code]', await evaluate('fetch("/__fixture/login-code").then(r => r.json()).then(x => x.code)'));
        await submit('input[name=Code]');
        await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
          location.pathname === ${JSON.stringify(users)}`), 'fresh shell after role change');
        await waitFor(() => evaluate(`(() => {
          if (document.body.innerText.includes('browser-role-target@example.test')) return true;
          const link = [...document.querySelectorAll('a')].find(x => x.textContent.trim() === '继续身份验证');
          if (!link) return false;
          link.click(); return true;
        })()`), 'authorize fresh workspace');
      }
      await rendered('browser-role-target@example.test');
      if (selfCloud) await rendered(adding ? '核对撤销本人云控制台角色' : '核对授予本人云控制台角色');
      else assert.equal(await evaluate(`${target}.innerText.includes('reader')`), adding);
      if (!selfCloud) assert.equal(await evaluate(`${target}.innerText.includes('无授权')`), true);
    }
    if (selfCloud) {
      // Keep the signed-in Cloud directory mounted through logout in another tab.
      await openLogoutTab();
      await command("Page.navigate", { url: personal });
      await personalReady();
      assert.equal(network.filter(x => x.startsWith("POST " + origin + "/login")).length, 3);
      assert.equal(network.some(x => x.startsWith("POST " + issuer + "/account/login")), false);
      for (const path of ["/admin/api/session", "/admin/api/identity/users", "/me/api/session"])
        assert.equal(await evaluate(`fetch("${path}").then(r => r.status)`), 200, path);
      // Return to the Cloud directory after the personal-center check. Use
      // the real Admin menu and require an acknowledged exit on this origin.
      await command('Page.navigate', { url: origin + users });
      await rendered('核对授予本人云控制台角色');
      await signOutFromMenu(false, '/me');
      await rendered('已退出管理台');
      assert.equal(await evaluate('location.origin + location.pathname'), origin + '/admin/login');
      assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/admin/logout ')).length, 1);

      for (const path of ['/admin/api/session','/admin/api/identity/users','/me/api/session'])
        assert.equal(await evaluate(`fetch('${path}').then(r => r.status)`), 401, path);
      activeTab = undefined;
      assert.equal(await evaluate('location.pathname'), users);
      if (await evaluate('document.visibilityState === "hidden"')) await command('Page.bringToFront');
      else await evaluate('window.dispatchEvent(new Event("focus"))');
      await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
        location.pathname === '/login' && !!document.querySelector('form[action^="/login?flow="] input[name=Password]')`),
        'Cloud directory requires sign-in on resume after logout');
      assert.equal(await evaluate("!!document.querySelector('tbody tr, [aria-label=本人的云控制台角色]')"), false);
      await command('Page.navigate', { url: personal });
      await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
        location.pathname === '/login' && !!document.querySelector('input[name=Password]')`),
        'Account requires a new login after exit');
    }
    return;
  }
  if (emailOnly) {
    await rendered(grantLabel);
    if (identityGrant) {
      const grant = `[...document.querySelectorAll('tbody button')].find(button =>
        button.textContent.trim() === ${JSON.stringify(grantLabel)})`;
      await fill('input[type=search]', 'browser-role-target@example.test');
      await waitFor(() => evaluate(`${grant}?.matches(':disabled')`), 'pause grants on the preceding list');
      await clickLabel('查询');
      await waitFor(() => evaluate(`document.querySelectorAll('tbody tr').length === 1 &&
        document.querySelector('tbody').innerText.includes('browser-role-target@example.test') &&
        ${grant}?.matches(':enabled')`), 'grant on the filtered user');
    }
    if (single) {
      // Expire the first bearer after the list loads, before the owner confirms.
      assert.equal(await evaluate("fetch('/__fixture/reject-session').then(r => r.status)"), 204);
      await command('Page.reload');
      await waitFor(() => evaluate(`(() => {
        if (document.body.innerText.includes(${JSON.stringify(grantLabel)})) return true;
        const link = [...document.links].find(x => x.textContent.trim() === '继续身份验证');
        if (!link) return false;
        link.click();
        return true;
      })()`), 'workspace session recovery');
      await rendered(grantLabel);
    }
    const security = await evaluate(`(() => {
      const row = [...document.querySelectorAll('tr')].find(x => x.innerText.includes('browser-role-target@example.test'));
      const summary = row?.querySelector('details summary');
      if (!summary) return null;
      summary.click();
      return summary.innerText;
    })()`);
    if (migration) assert.equal(security, null);
    else {
      assert.equal(security, '未绑定验证器');
      await rendered('有效共享会话 0 条');
    }
    if (!made) assert.equal(await evaluate("document.body.innerText.includes('授予PandaMade 管理台')"), false);
    if (!cloud) assert.equal(await evaluate("document.body.innerText.includes('授予云控制台')"), false);
    assert.equal(await evaluate("document.body.innerText.includes('变更角色')"), false);
    if (migration) {
      assert.equal(await evaluate("/变更角色|授予身份管理|撤销业务运营/.test(document.body.innerText)"), false);
      for (const path of ['user-roles', 'client-secret'])
        assert.equal(await evaluate(`fetch('/admin/api/identity/actions/${path}', {method: 'POST'}).then(r => r.status)`), 404);
    } else assert.equal(await evaluate("document.body.innerText.includes('订单与权益')"), false);
    if (identityGrant) {
      // The workspace must reject self-grant even with a valid session and CSRF token.
      assert.equal(await evaluate(`(async () => {
        const api = '/admin/api/identity/actions/';
        const { csrf } = await fetch(api + 'csrf').then(r => r.json());
        return (await fetch(api + 'application-grant', {
          method: 'POST', headers: { 'Content-Type': 'application/json', RequestVerificationToken: csrf },
          body: JSON.stringify({ targetId: ${JSON.stringify(platformSubject)},
            change: { applicationKey: 'account-admin', enabled: true, expectedVersion: 0 } }),
        })).status;
      })()`), 400);
    }
    await clickLabel(grantLabel);
  } else {
    await waitFor(() => evaluate(`(() => {
      const row = [...document.querySelectorAll('tr')].find(x => x.innerText.includes('browser-role-target@example.test'));
      const button = row?.querySelector('button');
      if (!button) return false;
      button.click(); return true;
    })()`), 'open target roles');
    await visible('input[type=checkbox]');
    await waitFor(() => evaluate(`(() => {
      const label = [...document.querySelectorAll('label')].find(x => x.textContent.trim() === 'reader');
      if (!label) return false;
      label.querySelector('input').click(); return true;
    })()`), 'select role');
    await clickLabel('前往安全确认');
  }
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(loginOrigin)} && location.pathname === '/account/security/admin-action' &&
    !document.querySelector('#action-confirm')?.hidden && document.querySelector('#action-confirm') !== null`), 'issuer action confirmation');
  if (single) {
    await rendered('将本人已有的业务运营和身份管理权限迁移到统一账号');
    assert.match(await evaluate('document.getElementById("action-name").textContent'), /审批摘要 [a-f0-9]{12}/);
  } else if (emailOnly) await rendered(grantLabel + '准入权限');
  await fill('#action-totp', await evaluate('fetch("/__fixture/action-code").then(r => r.json()).then(x => x.code)'));
  await fill('#action-password', password);
  if (single && process.env.MIGRATION_REENTRY) {
    await submitAcrossReentry(process.env.MIGRATION_REENTRY, '迁移结果待核对。');
    return;
  }
  await submit('#action-totp');
  if (single && process.env.MIGRATION_EXPECT_UNKNOWN === '1') {
    await rendered('迁移结果待核对。');
    assert.equal(await evaluate('location.hash'), '');
    assert.equal(await evaluate("document.querySelector('main code') === null"), true);
    return;
  }
  await rendered(emailOnly ? '应用授权已更新。' : '角色变更已提交。');
  assert.equal(await evaluate('location.hash'), '');
  assert.match(await evaluate('document.querySelector("main code")?.textContent ?? document.querySelector("code").textContent'), /^[a-f\d-]{36}$/i);

  if (single && process.env.MIGRATION_LOGOUT_ORDER === '1') {
    await evaluate(`(async () => {
      const s = await fetch('/admin/api/session').then(r => r.json());
      window.pendingExit = fetch('/admin/logout', { method: 'POST', redirect: 'manual',
        body: new URLSearchParams({ [s.csrfName]: s.csrfToken }) })
        .then(async r => [r.status, (await r.text()).includes('退出尚未完成')]);
    })()`);
    await waitFor(() => evaluate("fetch('/admin/api/session').then(r => r.status === 401)"), 'local logout before issuer reply');
    assert.deepEqual(await evaluate('window.pendingExit'), [503, true]);
    assert.equal(await evaluate("fetch('/admin/api/identity/users').then(r => r.status)"), 401);
    for (const path of ['/admin/challenge', '/admin/login?signedOut=1', '/admin/callback/pandaauth']) {
      assert.equal(await evaluate(`fetch('${path}', { redirect: 'manual' }).then(r => r.status)`), 503, path);
    }
    await command('Page.navigate', { url: admin });
    await rendered('退出尚未完成');
    const retry = await evaluate("new URLSearchParams(new FormData(document.querySelector('form'))).toString()");
    const repeat = () => evaluate(`fetch('/admin/logout', { method: 'POST', redirect: 'manual',
      body: new URLSearchParams(${JSON.stringify(retry)}) }).then(r => r.status)`);
    assert.equal(await repeat(), 503, 'issuer committed but acknowledgement lost');
    assert.equal(await evaluate("fetch('/admin/api/session').then(r => r.status)"), 401);
    assert.equal(await evaluate("fetch('/admin/login?signedOut=1').then(r => r.status)"), 503);
    await evaluate("document.querySelector('form').submit()");
    await rendered('已退出管理台');
    await command('Page.navigate', { url: admin });
    await waitFor(() => evaluate("location.pathname === '/login'"), 'issuer login after revocation');
    await login(operatorLogin, password);
    await visible('input[name=Code]');
    // Advance the fixture clock so this new login cannot reuse the migration TOTP.
    await fill('input[name=Code]', await evaluate('fetch("/__fixture/action-code").then(r => r.json()).then(x => x.code)'));
    await submit('input[name=Code]');
    await waitFor(() => evaluate(`location.pathname === ${JSON.stringify(users)}`), 'new admin login');
    assert.equal(await repeat(), 400, 'stale logout retry must not revoke a new login');
    assert.equal(await evaluate("fetch('/admin/api/session').then(r => r.status)"), 200);
    return;
  }

  if (personalFirst || identityGrant) {
    const revoke = identityGrant ? '撤销身份管理' : '撤销业务运营';
    await command('Page.navigate', { url: origin + users });
    await rendered(revoke);
    if (identityGrant) {
      await rendered('身份管理：需分配身份管理员角色，需本人绑定验证器');
      assert.equal(await evaluate(`fetch('/admin/api/identity/users').then(r => r.json()).then(({ items }) => {
        const target = items.find(user => user.email === 'browser-role-target@example.test');
        return target.identityRoles.length === 0 && target.applications.length === 1 &&
          target.applications[0] === 'identity-admin' && target.editableGrantVersions['identity-admin'] === 1;
      })`), true);
    }
    await clickLabel(revoke);
    await rendered(revoke + '准入权限');
    await fill('#action-totp', await evaluate('fetch("/__fixture/action-code").then(r => r.json()).then(x => x.code)'));
    await fill('#action-password', password);
    await submit('#action-totp');
    await rendered('应用授权已更新。');
    assert.equal(await evaluate('location.hash'), '');
  }
  // Leave the other application mounted while a second tab signs out.
  async function openLogoutTab() {
    const { targetId } = await command('Target.createTarget', { url: 'about:blank' });
    activeTab = (await command('Target.attachToTarget', { targetId, flatten: true })).sessionId;
    await command('Network.enable');
    await command('Page.bringToFront');
  }
  if (personalFirst) {
    await command('Page.navigate', { url: origin + users });
    await rendered('browser-role-target@example.test');
    await openLogoutTab();
  }
  if (emailOnly && !migration) {
    await command('Page.navigate', { url: personal });
    await personalReady();
    assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/login')).length, switchAccount ? 2 : 1);
    assert.equal(network.some(x => x.startsWith('POST ' + issuer + '/account/login')), false);
    for (const path of ['/admin/api/session', '/admin/api/identity/users'])
      assert.equal(await evaluate(`fetch('${path}').then(r => r.status)`), 200, path);
  }
  if (personalFirst) {
    // Two overlapping same-origin challenges followed by a retry. Never retain
    // redirect URLs or cookie values in test output.
    const cookieCount = async () => (await command('Network.getCookies', {
      urls: [origin + '/me/callback/login/pandaauth'],
    })).cookies.length;
    const before = await cookieCount();
    const complete = path => evaluate(`fetch('/me/login?continue=1&returnUrl=' + encodeURIComponent(${JSON.stringify(path)}),
      { mode: 'same-origin', cache: 'no-store' }).then(r => r.ok && r.redirected && new URL(r.url).pathname)`);
    assert.deepEqual(await Promise.all([complete('/me/security'), complete('/me/devices')]),
      ['/me/security', '/me/devices']);
    assert.equal(await complete('/me/security'), '/me/security');
    assert.equal(await cookieCount(), before, 'completed transactions must release temporary cookies');
    await personalReady();
    await signOutFromMenu(true);
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/me/signed-out'`), 'Me logout return');
    assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/me/api/logout ')).length, 1);
  } else if (identityGrant) {
    await visible('button.account-avatar');
    await openLogoutTab();
    await command('Page.navigate', { url: origin + users });
    await rendered('browser-role-target@example.test');
    await signOutFromMenu(false, '/me');
    await rendered('已退出管理台');
    assert.equal(await evaluate('location.pathname'), '/admin/login');
    assert.equal(network.filter(x => x.startsWith('POST ' + origin + '/admin/logout ')).length, 1);
  } else {
    await evaluate(`(async () => {
      const session = await fetch('/admin/api/session').then(r => r.json());
      const form = document.createElement('form'); form.method = 'post'; form.action = '/admin/logout';
      const input = document.createElement('input'); input.type = 'hidden'; input.name = session.csrfName; input.value = session.csrfToken;
      form.append(input); document.body.append(form); form.submit();
    })()`);
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === '/admin/login'`), 'shared logout return');
  }
  if (emailOnly && !migration) {
    for (const path of ['/admin/api/session', '/me/api/session'])
      assert.equal(await evaluate(`fetch('${path}').then(r => r.status)`), 401, path);
  }
  assert.equal(await evaluate(`fetch('/admin/api/identity/users').then(r => r.status)`), 401);
  if (emailOnly && !migration) {
    // A cleared BFF cookie alone cannot prove the issuer session was revoked.
    if (personalFirst || identityGrant) {
      activeTab = undefined;
      assert.equal(await evaluate('location.pathname'), personalFirst ? users : '/me/security');
      // Headless Shell keeps both tabs visible. Only simulate the focus
      // event there. In a full browser, restore the actual background tab.
      if (await evaluate('document.visibilityState === "hidden"')) await command('Page.bringToFront');
      else await evaluate('window.dispatchEvent(new Event("focus"))');
      if (identityGrant) {
        // Registration is enabled here. Follow the actual sign-in choice on the public entry page.
        const signIn = `document.querySelector('a[href^="/me/login?continue=1&"]')`;
        await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
          location.pathname === '/me/login' && !!${signIn} && !document.querySelector('button.account-avatar')`),
          'Me shows its public entry after admin logout');
        assert.equal(await evaluate(`new URL(${signIn}.href).searchParams.get('returnUrl')`), '/me/security');
        await evaluate(`${signIn}.click()`);
      }
    } else await command('Page.navigate', { url: personal });
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
      location.pathname === '/login' && !!document.querySelector('form[action^="/login?flow="] input[name=Password]')`),
      'explicit sign-in after shared logout');
  }
  console.log('Issuer, Account shell, identity action and logout passed in Chromium.');
}

async function recoverPassword(subject) {
  // Retain the Account cookie to prove that the old BFF session is revoked by reset.
  const session = () => evaluate('fetch("/me/api/session").then(r => r.status)');
  await command('Network.deleteCookies', { name: 'PandaAuth.PublicLogin.v1', url: origin + '/connect/authorize' });
  await navigate('/me/login?continue=1&returnUrl=%2Fme%2Fsecurity');
  const link = 'a[href^="/forgot-password?"]';
  await visible(link);
  assert.equal(await evaluate('document.documentElement.lang'), 'en');
  await rendered('Forgot password?');
  await evaluate(`document.querySelector(${JSON.stringify(link)}).click()`);
  await visible('input[name=Email]');
  assert.equal(await evaluate('location.origin + location.pathname'), origin + '/forgot-password');
  await fill('input[name=Email]', registrationEmail);
  await submit('input[name=Email]');
  await visible('input[name=Token]');
  assert.equal(await evaluate('location.origin + location.pathname'), origin + '/account/public/reset-password');
  await rendered('Recovery code from your email');
  const proof = await evaluate('fetch("/__fixture/mail").then(r => r.json()).then(m => m.proof)');
  assert(proof, 'Missing password reset proof');
  const next = registrationPassword + 'Reset9';
  for (const token of [(proof[0] === 'A' ? 'B' : 'A') + proof.slice(1), proof]) {
    await fill('input[name=Token]', token);
    await fill('input[name=NewPassword]', next);
    await submit('input[name=Token]');
    if (token !== proof) {
      await rendered('The code is invalid, already used or expired.');
      assert.equal(await session(), 200);
    }
  }
  await visible('input[name=UserName]');
  assert.equal(await evaluate('location.origin + location.pathname'), origin + '/login');
  assert.equal(await session(), 401);
  await login(registrationEmail, registrationPassword);
  await rendered('Incorrect email or password.');
  assert.equal(await session(), 401);
  await login(registrationEmail, next);
  await waitFor(() => evaluate(`location.pathname === '/me/security' && !location.hash &&
    fetch('/me/api/session').then(r => r.ok && r.json()).then(s => s.subject === ${JSON.stringify(subject)})`),
    'same subject after password recovery');
  assert(!network.some(request => request.includes(issuer + '/')), 'Recovery left Account');
}

async function verifyRenewal(subject) {
  await waitFor(() => evaluate(`location.pathname === '/me/security' && !location.hash &&
    fetch('/me/api/session').then(r => r.ok && r.json()).then(value => value.subject === ${JSON.stringify(subject)})`),
    'same subject after password session rotation');
  assert.equal(await evaluate(`fetch('/me/api/devices', { headers: { 'X-Expected-Subject': ${JSON.stringify(subject)} } }).then(r => r.status)`), 200);
  const {cookies} = await command('Network.getCookies', { urls: [origin + '/me/security', origin + '/connect/authorize'] });
  assert(!cookies.some(cookie => cookie.name === '__Host-PandaSecurityHandoff'));
  assert(cookies.some(cookie => cookie.name === 'PandaAuth.PublicLogin.v1' && cookie.session && cookie.secure && cookie.httpOnly));
}

async function changeWithTotp(email, subject) {
  const address = 'account-updated@example.test';
  await clickLabel(email ? 'Change sign-in email' : 'Change password');
  await visible('#credential-totp');
  if (email) await fill('#new-login-email', address);
  const submitChange = async () => {
    await fill('#change-email-password', registrationPassword);
    if (!email) await fill('#new-password', registrationPassword + 'New7');
    await clickLabel(email ? 'Send verification email' : 'Save new password');
  };
  // Bypass HTML validation only, to exercise server-side rejection.
  await evaluate("document.querySelector('#credential-totp').form.noValidate = true");
  for (const attempt of ['missing', 'malformed', 'replay']) {
    if (attempt === 'malformed') await fill('#credential-totp', 'abcdef');
    if (attempt === 'replay') await fill('#credential-totp', await evaluate('window.usedEnrollmentCode'));
    await submitChange();
    await rendered('Enter a fresh code from your authenticator.');
    assert.equal(await evaluate("document.querySelector('#credential-totp').value === ''"), true);
    assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 200);
  }
  await sleep(32000 - Date.now() % 30000);
  await evaluate("window.fillFixtureOtp('#credential-totp').then(() => delete window.fillFixtureOtp)");
  await submitChange();
  if (email) {
    await visible('#login-email-token');
    const mail = () => evaluate("fetch('/__fixture/mail').then(r => r.json())");
    const pending = await mail();
    assert.equal(pending.address, address);
    await fill('#login-email-token', pending.proof);
    await clickLabel('Confirm change');
    await rendered('Your sign-in email was changed. Please sign in again.');
    assert.equal((await mail()).previous, registrationEmail);
    assert.equal(await evaluate('fetch("/me/api/session").then(r => r.status)'), 401);
  } else {
    await verifyRenewal(subject);
  }
}

async function credentials(subject) {
  const session = () => evaluate('fetch("/me/api/session").then(r => r.status)');
  const changed = 'account-updated@example.test';
  const next = registrationPassword + 'New7';
  async function relogin(email, password) {
    assert.equal(await session(), 401);
    await clickLabel('Sign in again');
    await waitFor(() => evaluate("['/me/login','/login'].includes(location.pathname)"), 'relogin route');
    if (await evaluate("location.pathname === '/me/login'")) {
      await waitFor(() => evaluate(`(() => {
        const action = [...document.querySelectorAll('a,button')].find(x => x.textContent.trim() === 'Continue to sign in');
        if (!action) return false;
        action.click(); return true;
      })()`), 'continue to sign in');
    }
    await login(email, password);
    await waitFor(() => evaluate(`location.pathname === '/me/security' && fetch('/me/api/session').then(r => r.ok && r.json()).then(s => s.subject === ${JSON.stringify(subject)})`), 'same subject after reauthentication');
  }
  await clickLabel('Open security settings');
  await clickLabel('Change password');
  for (const password of ['wrong', registrationPassword]) {
    await fill('#change-email-password', password);
    await fill('#new-password', next);
    await clickLabel('Save new password');
    if (password === 'wrong') {
      await rendered('Your current password is incorrect.');
      assert.equal(await session(), 200);
    }
  }
  await rendered('Your password was changed. Please sign in again.');
  await relogin(registrationEmail, next);
  await clickLabel('Open security settings');
  await clickLabel('Change sign-in email');
  await fill('#new-login-email', changed);
  await fill('#change-email-password', next);
  await clickLabel('Send verification email');
  await visible('#login-email-token');
  const mail = () => evaluate("fetch('/__fixture/mail').then(r => r.json())");
  const pending = await mail();
  assert.equal(pending.address, changed);
  assert(pending.proof);
  assert.equal(pending.currentAddress, registrationEmail);
  assert(pending.currentProof && pending.currentProof !== pending.proof);
  await fill('#current-email-token', pending.currentProof);
  await fill('#login-email-token', 'invalid');
  await clickLabel('Confirm change');
  await rendered('The verification token is incorrect, already used, or expired.');
  assert.equal((await mail()).notices, 0);
  assert.equal(await session(), 200);
  assert(await evaluate("['#login-email-token', '#current-email-token'].every(id => !document.querySelector(id).value)"));
  await fill('#current-email-token', pending.currentProof);
  await fill('#login-email-token', pending.proof);
  await clickLabel('Confirm change');
  await rendered('Your sign-in email was changed. Please sign in again.');
  const receipt = await mail();
  assert.equal(receipt.notices, 1);
  assert.equal(receipt.previous, registrationEmail);
  await relogin(changed, next);
}

async function registerAccount(authority) {
  await navigate('/me/login');
  if (['public-security', 'public-security-zh'].includes(journeyMode))
    assert.equal(await evaluate('document.documentElement.lang'), chinese ? 'zh-CN' : 'en');
  await submit('form[action="/me/register"]');
  if (registerSecurity) {
    await rendered(chinese ? '发送验证码' : 'Send verification code');
    assert.equal(await evaluate('document.documentElement.lang'), chinese ? 'zh-CN' : 'en');
  }
  await fill('input[name=Email]', registrationEmail);
  await submit('input[name=Email]');
  await visible('input[name=Proof]');
  if (registerSecurity) await rendered(chinese ? '邮箱验证码' : 'Email verification code');
  const proof = await evaluate('fetch("/__fixture/mail").then(response => response.json()).then(value => value.proof)');
  assert(proof, 'Synthetic mail sink did not receive a registration confirmation');
  await fill('input[name=Proof]', proof);
  await fill('input[name=Password]', registrationPassword);
  await submit('input[name=Password]');
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} &&
    fetch("/me/api/session").then(r => r.status === 200)`), 'OIDC callback and authenticated session');
  assert(network.some(request => request.includes(`${authority}/connect/authorize`)), 'Account login must use the Auth issuer');
  assert(network.some(request => request.includes(`${origin}/me/callback/login/pandaauth`)), 'Account login must return to /me');
  const { cookies: accountCookies } = await command('Network.getCookies', { urls: [origin + '/me/'] });
  assert(!accountCookies.some(cookie => cookie.name === 'panda.entry.lang'));
  assert(accountCookies.length > 0 && accountCookies.every(cookie => cookie.domain === 'account.pandacloud.cc'),
    'Account session cookies must be host-only');

  const publicSubject = await evaluate('fetch("/me/api/session").then(r => r.json()).then(s => s.subject)');
  assert(publicSubject, "Authenticated subject is missing");
  return publicSubject;
}

async function registerAndSubscribe() {
  const publicSubject = await registerAccount(issuer);
  await navigate('/me/profile');
  await clickLabel('Edit profile');
  await fill('#profile-name', 'PandaAccount Browser Fixture');
  await evaluate('document.querySelector("#profile-name").closest("form").requestSubmit()');
  await waitFor(() => evaluate('fetch("/me/api/profile").then(r => r.ok && r.json()).then(p => p.displayName === "PandaAccount Browser Fixture")'),
    'Saved profile');
  await navigate('/me/my-apps');
  await rendered('PandaDrive');
  if (process.env.PANDA_ACCOUNT_TEST_STATUS_CONTROL) {
    const control = new URL(process.env.PANDA_ACCOUNT_TEST_STATUS_CONTROL);
    assert.equal(control.protocol, 'http:');
    assert.equal(control.hostname, '127.0.0.1');
    assert.equal(control.pathname, '/');
    assert(Number(control.port) >= 1024 && !control.username && !control.password && !control.search && !control.hash,
      'Use a loopback-only status fixture on its isolated listener');
    async function changeProductState(action) {
      const response = await fetch(new URL(action, control), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ subject: publicSubject }),
        signal: AbortSignal.timeout(10000),
      });
      assert.equal(response.status, 204, `Product status fixture did not complete ${action}`);
      await navigate('/me/my-apps');
    }
    async function assertAppStates(bamboo, drive) {
      await waitFor(() => evaluate(`(() => {
        const cards = Array.from(document.querySelectorAll("li"));
        const status = name => cards.find(card => card.querySelector("h2")?.textContent === name)
          ?.querySelector("p")?.textContent;
        return status("Bamboo") === ${JSON.stringify(bamboo)} && status("PandaDrive") === ${JSON.stringify(drive)};
      })()`), `Bamboo ${bamboo} and PandaDrive ${drive}`);
    }
    await assertAppStates('Not activated', 'Not activated');
    await changeProductState('open-bamboo');
    await assertAppStates('Activated', 'Not activated');
    await changeProductState('open-drive');
    await assertAppStates('Activated', 'Activated');
    const suppliedHeader = await evaluate(`fetch("/me/api/my-apps", {
      headers: {"X-Account-Subject": "unopened-other-subject"},
    }).then(response => response.json())`);
    assert.deepEqual(Object.fromEntries(suppliedHeader.apps.map(app => [app.id, app.status])),
      { bamboo: 'opened', 'panda-drive': 'opened' }, 'The browser subject header must be ignored');
    await changeProductState('stop-drive');
    await assertAppStates('Activated', 'Access status unknown');
    console.log('Both real product states followed the authenticated public subject, including a single-provider outage.');
  }
  await navigate('/me/subscriptions');
  await rendered('Fixture · bamboo');
  await rendered('Bamboo · Free');
  await rendered('Pandy · Free');
  await clickLabel('Confirm free subscription');
  await clickLabel('Confirm subscription');
  await rendered('Subscription confirmed.');
  await rendered('Zero-value order');
  await clickLabel('Cancel subscription');
  await clickLabel('Confirm cancellation');
  await rendered('Subscription canceled.');
  await rendered('No optional subscriptions.');
  await rendered('Bamboo · Free');
  await rendered('Pandy · Free');
  assert.equal(await evaluate('fetch("/me/api/billing/entitlements").then(r => r.json()).then(data => data.length)'), 0);

  await logoutPublic();
  if (emailOnly) {
    await command('Page.navigate', { url: origin + '/me/login?continue=1&returnUrl=%2Fme%2Fmy-apps' });
    await login(registrationEmail, registrationPassword, "/account/public/login");
    await waitFor(() => evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === "/me/my-apps" &&
      fetch("/me/api/session").then(r => r.ok && r.json()).then(session => session.subject === ${JSON.stringify(publicSubject)})`),
      'same subject after signing in with the verified email');
    assert.equal(await evaluate('fetch("/me/api/profile").then(r => r.json()).then(p => p.displayName)'), 'PandaAccount Browser Fixture');
    assert.equal(await evaluate('fetch("/me/api/billing/entitlements").then(r => r.json()).then(items => items.length)'), 0);
    await logoutPublic();
  }
  await command('Page.navigate', { url: origin + '/admin' });
  await waitFor(() => evaluate(`location.origin === ${JSON.stringify(issuer)}`), 'admin challenge on the Auth issuer');
  const operatorPassword = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(value => value.password)');
  assert(operatorPassword, "Platform operator fixture is unavailable");
  await login(operatorLogin, operatorPassword);
  await rendered('订单与权益');
  assert(network.some(request => request.includes(`${origin}/admin/callback/pandaauth`)), 'Admin login must return to /admin');
  await navigate('/admin/orders?subject=' + encodeURIComponent(publicSubject));
  await rendered(publicSubject);
  await rendered('已取消');

  await navigate('/admin/');
  const draft = 'form:has(input[name=operation][value="app.draft"])';
  await fill(draft + ' input[name=appId]', 'browser-admin-app');
  await fill(draft + ' input[name=name]', 'Admin joint fixture');
  await submit(draft);
  const publish = 'form:has(input[name=operation][value="app.publish"]):has(input[name=appId][value="browser-admin-app"])';
  await visible(publish + ' button');
  await submit(publish);
  await waitFor(() => evaluate(`Array.from(document.querySelectorAll("table tr")).some(
    row => row.innerText.includes("browser-admin-app") && row.innerText.includes("已上架"))`), 'published application');
  console.log('Real public registration and zero-value subscription plus platform operator order review and publication verified.');
}

async function salesAdministrator(decline) {
  await navigate('/me/login?continue=1&returnUrl=%2Fme%2Forganizations');
  await waitFor(() => evaluate('location.pathname === "/login"'), 'Account sign-in');
  const password = await evaluate('fetch("/__fixture/operator").then(r => r.json()).then(x => x.password)');
  await login(operatorLogin, password);
  await visible('input[name=Code]');
  await fill('input[name=Code]', await evaluate('fetch("/__fixture/login-code").then(r => r.json()).then(x => x.code)'));
  await submit('input[name=Code]');
  await waitFor(() => evaluate('location.pathname === "/me/organizations"'), 'Sales nominations');
  assert.equal(await evaluate('fetch("/me/api/session").then(r => r.json()).then(s => s.subject)'), platformSubject);

  const review = async () => {
    await clickLabel(decline ? 'Decline nomination' : 'Accept administrator nomination');
    await waitFor(() => evaluate('location.pathname === "/me/hosted-security" && location.hash === ""'), 'same-origin Sales verification');
    await visible('input[name=password]');
    await rendered('Joint Sales');
  };
  await review();
  if (!decline) {
    await fill('input[name=password]', password + 'wrong');
    await fill('input[name=code]', '000000');
    await submit('input[name=password]');
    await rendered('Verification wasn’t completed. Return to My organizations to review the nomination.');
    await clickLabel('Back to My organizations');
    await review();
  }
  const code = await evaluate('fetch("/__fixture/action-code").then(r => r.json()).then(r => r.code)');
  await fill('input[name=password]', password);
  await fill('input[name=code]', code);
  await submit('input[name=password]');
  await rendered(decline ? 'You declined the nomination.' : 'You accepted the nomination. An operator still needs to complete setup.');
  const route = await evaluate('Array.from(document.links).find(link => link.textContent.trim() === "Open organization center")?.getAttribute("href")');
  if (decline) assert.equal(route, undefined);
  else assert.match(route, /^\/org\/[a-f0-9-]{36}$/);
  const { cookies } = await command('Network.getCookies', { urls: [origin + '/me/'] });
  assert(!cookies.some(cookie => cookie.name === '__Host-PandaSecurityHandoff'));
  await clickLabel('Back to My organizations');
  await waitFor(() => evaluate(`location.pathname === "/me/organizations" &&
    fetch("/me/api/sales-administrator-offers", { headers: {
      "X-Expected-Subject": ${JSON.stringify(platformSubject)}
    }}).then(r => r.ok && r.json()).then(result => result.items.length === 0)`), 'consumed nomination absent from pending list');
}

async function login(identifier, password, loginPath = '/account/login') {
  const credential = 'input[name=UserName]';
  await visible(credential);
  const action = await evaluate(`document.querySelector(${JSON.stringify(credential)}).form.getAttribute("action")`);
  const accountLogin = emailOnly && journeyMode !== 'roles-issuer' && (identityJourney || deviceJourney || productJourney || hostedSecurity ||
    ['oasis-first', 'account-oasis'].includes(journeyMode));
  assert.equal(action, accountLogin ? '/login?flow=email'
    : emailOnly ? loginPath + '/email' : loginPath);
  await fill(credential, identifier);
  await fill('input[name=Password]', password);
  await submit(credential);
}

async function logoutPublic() {
  await evaluate(`(async () => {
    const { token } = await fetch("/me/api/antiforgery").then(r => r.json());
    const form = document.createElement("form");
    form.method = "POST";
    form.action = "/me/api/logout";
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = "__RequestVerificationToken";
    input.value = token;
    form.append(input);
    document.body.append(form);
    form.submit();
  })()`);
  await waitFor(() => evaluate('fetch("/me/api/session").then(r => r.status === 401)'), 'post-logout refusal');
}
