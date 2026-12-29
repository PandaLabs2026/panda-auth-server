// Keep full URL, form, proof, and history inspection inside this isolated process.
export async function bambooEntry({ journeyMode, command, socket, evaluate, visible, waitFor, fill, submit,
  clickLabel, origin, issuer, registrationEmail, registrationPassword }) {
  const product = 'https://bamboo.pandacloud.cc';
  const control = journeyMode.startsWith('bamboo-control-');
  const shared = journeyMode.endsWith('-shared');
  const language = shared ? 'en' : 'zh-CN';
  const forms = ['/login', '/register', '/forgot-password', '/recovery', '/verify', '/entry-error'];
  const fixed = ['/', '/account/register', '/account/login', '/connect/authorize', '/callback/pandaauth',
    '/documents', '/account/entry-failed', '/account/public/register', ...forms];
  let revisionPath;
  let stage = 'start';
  let violation = false;
  let authorizations = 0;
  let callbacks = 0;
  let issuerRequests = 0;
  let opened = 0;
  let entitlementFailures = 0;
  let lastSessionStatus = 0;
  let lastEntitlementStatus = 0;
  let failedScripts = 0;
  let historyChecks = 0;
  const checkedForms = new Set();
  const events = [];
  const expression = (fn, args) => '(' + fn.toString() + ')(' + JSON.stringify(args) + ')';
  function check(value) { if (!value) throw new Error('Bamboo browser assertion'); }
  function inspect(url, document, committed, status) {
    if (!url.startsWith('http')) return;
    const parsed = new URL(url);
    const { origin: site, pathname, search, hash } = parsed;
    if (site === issuer) issuerRequests++;
    if (!control && site !== origin && site !== product) violation = true;
    if (!document) return;
    const path = fixed.includes(pathname) ? pathname : '/other';
    if (events.length === 7) events.shift();
    events.push([site === product ? 'Bamboo' : site === origin ? 'Account' : 'other', path, status]);
    if (control) return;
    if (site === origin && forms.includes(pathname)) {
      if (hash || search) violation = true;
    } else if (site === origin && pathname === '/connect/authorize') {
      if (committed || hash) violation = true;
      if (status === 'request') authorizations++;
    } else if (site === product && pathname === '/callback/pandaauth') {
      if (committed || hash) violation = true;
      if (status === 'request') callbacks++;
    } else if (site === product && revisionPath && pathname + search + hash === revisionPath) {
      // Only the exact permanent link created by this authenticated author.
    } else if (site === product && revisionPath && pathname === '/account/login' && !committed &&
               search === '?returnUrl=' + encodeURIComponent(revisionPath) && !hash) {
      // The login challenge is never a committed history entry.
    } else if (site !== product || search || hash) violation = true;
  }
  function observe(event) {
    const { method, params } = JSON.parse(event.data);
    if (method === 'Network.requestWillBeSent') {
      const { request, type, redirectResponse } = params;
      inspect(request.url, type === 'Document', false, 'request');
      if (request.method === 'POST' && request.url === product + '/api/internet/workspaces/personal') opened++;
      if (redirectResponse && type === 'Document') {
        const location = redirectResponse.headers.location || redirectResponse.headers.Location;
        if (location) inspect(new URL(location, redirectResponse.url).href, true, false, redirectResponse.status);
      }
    }
    if (!control && method === 'Network.responseReceived' && params.type === 'Document') {
      const { response } = params;
      const path = new URL(response.url);
      if (path.origin === origin && forms.includes(path.pathname)) {
        const headers = Object.fromEntries(Object.entries(response.headers).map(([key, value]) => [key.toLowerCase(), value]));
        const policy = headers['content-security-policy'] || '';
        const protectedForm = response.status === 200 && !response.fromServiceWorker &&
          headers['cache-control']?.includes('no-store') && headers['referrer-policy'] === 'no-referrer' &&
          headers['x-frame-options'] === 'DENY' && ["default-src 'self'", "script-src 'none'",
            "worker-src 'none'", "frame-ancestors 'none'"].every(rule => policy.includes(rule));
        if (!protectedForm) violation = true;
        else checkedForms.add(path.pathname);
      }
    }
    if (method === 'Network.responseReceived') {
      const { url, status } = params.response;
      if (url === product + '/api/internet/session') lastSessionStatus = status;
      if (url === product + '/api/internet/entitlement') {
        lastEntitlementStatus = status;
        if (status === 503) entitlementFailures++;
      }
      if (params.type === 'Script' && status >= 400) failedScripts++;
    }
    if (method === 'Page.frameNavigated' && !params.frame.parentId) inspect(params.frame.url, true, true, 'document');
  }
  async function history() {
    const navigation = await command('Page.getNavigationHistory');
    for (const item of navigation.entries) inspect(item.url, true, true, 'history');
    historyChecks++;
    check(!violation && !issuerRequests);
    return navigation;
  }
  async function width(viewport) {
    await command('Emulation.setDeviceMetricsOverride', { width: viewport, height: 850, deviceScaleFactor: 1, mobile: false });
    check(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'));
  }
  async function form(path) {
    stage = path;
    await waitFor(() => evaluate('location.href === ' + JSON.stringify(origin + path) +
      ' && document.readyState === "complete" && document.forms.length > 0'), 'clean form');
    check(checkedForms.has(path));
    check(await evaluate('document.documentElement.lang === ' + JSON.stringify(language)));
    check(await evaluate('!document.scripts.length && !navigator.serviceWorker?.controller && !document.referrer.includes("?")'));
    check(await evaluate('Array.from(document.forms).every(f => f.method === "post" && f.action === location.href && ' +
      'f.elements.EntryStamp && f.elements.__RequestVerificationToken && !f.elements.Intent && !f.elements.Continuation && !f.elements.ReturnUrl)'));
    check(await evaluate('!document.documentElement.innerHTML.includes("auth.pandacloud.cc") && ' +
      '!document.cookie.includes("PandaEntry-") && !localStorage.length && !sessionStorage.length'));
    await history();
  }
  const press = selector => evaluate('document.querySelector(' + JSON.stringify(selector) + ').click()');
  const action = name => press('button[name=EntryAction][value=' + name + ']');
  async function home() {
    stage = 'home';
    await waitFor(() => evaluate('location.href === ' + JSON.stringify(product + '/') +
      ` && document.querySelector('a[href="/account/login"]')?.checkVisibility({visibilityProperty: true})`), 'home');
  }
  async function startWriting() {
    stage = 'registration-ready';
    await waitFor(() => evaluate(`(() => {
      const form = document.querySelector('form[action="/account/register"]');
      const button = form?.querySelector('button:enabled');
      return !!button?.checkVisibility({visibilityProperty: true}) &&
        !!form.elements.namedItem('__RequestVerificationToken')?.value;
    })()`), stage);
    await clickLabel('免费开始写作');
  }
  socket.addEventListener('message', observe);
  try {
    // Keep Chromium's language preference aligned across the Bamboo → Account navigation.
    const userAgent = await evaluate('navigator.userAgent');
    await command('Emulation.setUserAgentOverride', { userAgent, acceptLanguage: language });
    await command('Network.setExtraHTTPHeaders', { headers: { 'Accept-Language': language } });
    await command('Page.navigate', { url: product + '/' });
    await home();
    if (journeyMode === 'bamboo-entry-mfa') {
      await press('a[href="/account/login"]');
      await form('/login');
      await action('forgot');
      await form('/forgot-password');
      const member = 'security-admin@example.test';
      const replacement = registrationPassword + 'Reset9';
      await fill('#email', member);
      await submit('#email');
      await form('/recovery');
      await width(320);
      const reset = await evaluate('fetch("/__fixture/mail").then(r => r.json()).then(m => m.proof)');
      check(!!reset && await evaluate(expression(code => !document.documentElement.innerHTML.includes(code), reset)));
      await fill('#code', reset);
      await fill('#password', replacement);
      await submit('#password');
      await form('/login');
      check(!callbacks && !opened);
      await fill('#identifier', member);
      await fill('#password', replacement);
      await submit('#password');
      await form('/verify');
      await width(390);
      await fill('#code', 'invalid');
      await submit('#code');
      await visible('[role=alert]');
      await form('/verify');
      check(!callbacks && !opened);
      const code = await evaluate('fetch("/__fixture/mail").then(r => r.json()).then(m => m.totp)');
      check(!!code);
      await fill('#code', code);
      await submit('#code');
      stage = 'verified-return';
      await waitFor(() => evaluate('location.origin === ' + JSON.stringify(product) +
        ' && document.body?.innerText.includes("创建个人空间")'), 'verified identity');
      check(callbacks === 1 && !opened);
      check(await evaluate('fetch("/api/internet/session").then(r => r.json()).then(s => !s.workspaces.length && s.needsOpening)'));
      await history();
      console.log('Bamboo browser checks passed', journeyMode, { authorizations, callbacks, opened, issuerRequests, historyChecks });
      return;
    }
    await startWriting();
    if (control) {
      stage = 'legacy-control';
      await waitFor(() => evaluate('location.origin === ' + JSON.stringify(shared ? origin : issuer) +
        ' && location.search.length > 512 && new URLSearchParams(location.search).has("intent")'), 'old registration');
      check(shared ? !issuerRequests : issuerRequests > 0);
      console.log('Bamboo browser checks passed', journeyMode, 'legacy landing detected');
      return;
    }
    await form('/register');
    await width(320);
    await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', windowsVirtualKeyCode: 9 });
    await command('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', windowsVirtualKeyCode: 9 });
    check(await evaluate('document.activeElement?.tagName === "INPUT"'));
    await command('Page.reload', { ignoreCache: true });
    await waitFor(() => evaluate('performance.getEntriesByType("navigation")[0]?.type === "reload"'), 'reload');
    await form('/register');
    await action('login');
    await form('/login');
    await width(390);
    await fill('#identifier', registrationEmail);
    await fill('#password', 'incorrect');
    await submit('#password');
    await visible('[role=alert]');
    await form('/login');
    await action('forgot');
    await form('/forgot-password');
    await fill('#email', registrationEmail);
    await submit('#email');
    await form('/recovery');
    await action('login');
    await form('/login');
    await action('cancel');
    await home();
    check(!opened);
    await press('a[href="/account/login"]');
    await form('/login');
    stage = 'history-back';
    const previous = await history();
    await command('Page.navigateToHistoryEntry', { entryId: previous.entries[previous.currentIndex - 1].id });
    await home();
    await history();
    const next = await command('Page.getNavigationHistory');
    await command('Page.navigateToHistoryEntry', { entryId: next.entries[next.currentIndex + 1].id });
    await form('/login');
    await action('cancel');
    await home();

    await startWriting();
    await form('/register');
    await width(1280);
    await fill('#email', registrationEmail);
    await submit('#email');
    stage = 'registration-code';
    await visible('input[name=Proof]');
    await form('/register');
    const proof = await evaluate('fetch("/__fixture/mail").then(r => r.json()).then(m => m.proof)');
    check(!!proof);
    await fill('#code', proof);
    await fill('#password', registrationPassword);
    await submit('#password');
    if (!shared) {
      stage = 'entitlement-unavailable';
      await waitFor(() => evaluate('document.body?.innerText.includes("暂时无法核对方案，请重试。")'), 'entitlement failure');
      stage = 'check-disabled-opening';
      check(entitlementFailures === 1 && !opened && await evaluate('Array.from(document.querySelectorAll("button")).some(b => ' +
        'b.innerText === "创建个人空间" && b.disabled)'));
      stage = 'retry-entitlement';
      await clickLabel('重新核对');
    }
    stage = 'personal-offer';
    await waitFor(() => evaluate('location.origin === ' + JSON.stringify(product) +
      ' && document.body?.innerText.includes("创建个人空间") && document.body?.innerText.includes("Bamboo Free")'), 'personal offer');
    check(!opened && callbacks === 1);
    check(await evaluate('fetch("/api/internet/session").then(r => r.json()).then(s => !s.workspaces.length && s.needsOpening)'));
    await width(320);
    await history();
    await clickLabel('创建个人空间');
    stage = 'workspace';
    await waitFor(() => evaluate('location.pathname === "/documents" && document.body?.innerText.includes("个人空间")'), 'workspace');
    check(opened === 1 && authorizations >= 4);
    check(await evaluate('fetch("/api/internet/session").then(r => r.json()).then(s => s.workspaces.length === 1 && !s.needsOpening)'));
    await history();
    const { cookies } = await command('Network.getCookies', { urls: [origin + '/'] });
    check(!cookies.some(c => c.name.startsWith('__Host-PandaEntry-')));
    check(cookies.some(c => c.name === 'PandaAuth.PublicLogin.v1') === shared);
    stage = 'draft';
    const manuscript = '再次登录仍能打开这份未发布文稿';
    const { draft, revision } = await evaluate(expression(async text => {
      const { workspaces: [owner] } = await fetch('/api/internet/session').then(r => r.json());
      const root = '/api/internet/workspaces/' + owner.id + '/documents';
      const headers = { 'Content-Type': 'application/json',
        'X-CSRF-TOKEN': (await fetch('/api/internet/antiforgery').then(r => r.json())).token };
      const result = await fetch(root, { method: 'POST', headers,
        body: JSON.stringify({ parentId: owner.defaultLibraryId, title: 'Memo', markdown: text }) });
      const { id } = await result.json();
      if (!result.ok || !id) return {};
      const draft = root + '/' + id + '/';
      const { draftRevision } = await fetch(draft).then(r => r.json());
      const pin = await fetch(draft + 'draft-history/' + draftRevision + '/pin', { method: 'POST', headers });
      return pin.ok ? { draft, revision: '/documents/' + id + '/draft-history/' + draftRevision + '?workspace=' + owner.id } : {};
    }, manuscript));
    check(!!draft && !!revision);
    revisionPath = revision;
    stage = 'logout';
    check(await evaluate(expression(async ({ shared, draft }) => {
      const headers = { 'X-CSRF-TOKEN': (await fetch('/api/internet/antiforgery').then(r => r.json())).token };
      const reply = await fetch('/account/logout', { method: 'POST', headers });
      return reply.status === 200 && !reply.redirected &&
        (reply.headers.get('X-Panda-Sso-Revoked') === '1') === shared &&
        (await fetch(draft)).status === 401;
    }, { shared, draft })));
    stage = 'signed-out-revision';
    await command('Page.navigate', { url: product + revisionPath });
    await waitFor(() => evaluate('document.querySelector("form input[name=returnUrl]")?.value === ' +
      JSON.stringify(revisionPath)), 'revision login');
    await press('a[href^="/account/login?returnUrl="]');
    await form('/login');
    await fill('#identifier', registrationEmail);
    await fill('#password', registrationPassword);
    await submit('#password');
    stage = 'reopen';
    await waitFor(() => evaluate('location.href === ' + JSON.stringify(product + revisionPath) +
      ' && document.readyState === "complete" && document.body?.innerText.includes(' + JSON.stringify(manuscript) + ')'), 'return');
    check(opened === 1 && callbacks === 2);
    check(await evaluate(expression(async ({ draft, manuscript }) => {
      const session = await fetch('/api/internet/session').then(r => r.json());
      const content = await fetch(draft).then(r => r.json());
      return session.workspaces.length === 1 && !session.needsOpening && content.draft[0].text === manuscript;
    }, { draft, manuscript })));
    await history();
    console.log('Bamboo browser checks passed', journeyMode, { authorizations, callbacks, opened, issuerRequests, historyChecks });
  } catch {
    console.error('Bamboo entry stage', stage, {
      violation, issuerRequests, authorizations, callbacks, opened, historyChecks, failedScripts,
      lastSessionStatus, lastEntitlementStatus, entitlementFailures,
    }, events);
    throw new Error('Bamboo entry check failed');
  } finally {
    socket.removeEventListener('message', observe);
  }
}
