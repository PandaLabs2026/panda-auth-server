(() => {
  const path = "/account/security/admin-action";
  const status = document.getElementById("action-status");
  const form = document.getElementById("action-confirm");
  const totp = document.getElementById("action-totp");
  const password = document.getElementById("action-password");
  const ticket = new URLSearchParams(location.hash.slice(1)).get("ticket");
  history.replaceState(history.state, "", path);

  if (!ticket || !/^[A-Za-z0-9_-]{1,16384}$/.test(ticket)) {
    status.textContent = "确认请求已失效，请返回身份管理重新发起。";
    return;
  }

  const headers = { "X-Panda-Admin-Action": ticket };
  const names = {
    "admin.cloud.self-add": "为本人授予云控制台管理员角色 cloud-admin，提交后需重新登录",
    "admin.cloud.self-remove": "撤销本人的云控制台管理员角色 cloud-admin，提交后需重新登录",
    "admin.users.migrate-approved-grants": "将本人已有的业务运营和身份管理权限迁移到统一账号",
    "admin.users.set-application-grant": "变更应用授权",
    "admin.users.update-roles": "变更用户角色",
    "admin.clients.rotate-secret": "轮换客户端密钥",
  };
  void open();

  async function open() {
    try {
      const response = await fetch(path + "/details", { headers, cache: "no-store", redirect: "error" });
      if (response.status === 401) {
        status.textContent = "无法核验发起操作时的登录会话或权限，本页未提交操作。请返回身份管理核对状态。";
        return;
      }
      if (!response.ok) throw new Error();
      const detail = await response.json();
      if (!Object.hasOwn(names, detail.operation) || typeof detail.csrf !== "string") throw new Error();
      let name = names[detail.operation];
      if (detail.operation === "admin.users.migrate-approved-grants") {
        if (typeof detail.migrationDigest !== "string" || !/^[a-f0-9]{64}$/.test(detail.migrationDigest)
            || detail.passwordRequired !== true) throw new Error();
        name += "（审批摘要 " + detail.migrationDigest.slice(0, 12) + "…）";
      }
      if (detail.operation === "admin.users.set-application-grant") {
        const apps = { "account-admin": "业务运营", "identity-admin": "身份管理", "cloud-console": "云控制台", "pandamade-admin": "PandaMade 管理台" };
        const change = detail.change;
        if (!change || !Object.hasOwn(apps, change.applicationKey) || typeof change.enabled !== "boolean") throw new Error();
        name = (change.enabled ? "授予" : "撤销") + apps[change.applicationKey] + "准入权限";
      }
      document.getElementById("action-name").textContent = name;
      const selfCloud = detail.operation === "admin.cloud.self-add" || detail.operation === "admin.cloud.self-remove";
      if (selfCloud) {
        if (detail.passwordRequired !== true || typeof detail.actionId !== "string" ||
            !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(detail.actionId) ||
            detail.actionId === "00000000-0000-0000-0000-000000000000") throw new Error();
        document.getElementById("action-target-label").textContent = "操作号";
      }
      document.getElementById("action-target").textContent = selfCloud ? detail.actionId : detail.targetId;
      if (detail.operation === "admin.users.update-roles") {
        if (!Array.isArray(detail.roles) || !detail.targetId) throw new Error();
        document.getElementById("action-target-label").textContent = "目标账号 ID";
        const back = document.getElementById("action-return");
        back.href = "https://account.pandacloud.cc/admin/identity/users";
        back.textContent = "返回用户管理";
      }
      if (Array.isArray(detail.roles)) {
        const roles = document.getElementById("action-roles");
        roles.textContent = detail.roles.length ? detail.roles.join("、") : "移除全部角色";
        roles.hidden = document.getElementById("action-roles-label").hidden = false;
      }
      password.required = detail.passwordRequired === true;
      document.getElementById("action-password-field").hidden = !password.required;
      document.getElementById("action-details").hidden = false;
      form.addEventListener("submit", event => {
        event.preventDefault();
        void confirm(detail.csrf);
      }, { once: true });
      status.textContent = selfCloud
        ? "请保存操作号，再输入当前密码和认证器验证码。若未收到结果，请凭此号核对，勿重复提交。"
        : password.required
        ? "请核对操作和目标，输入当前密码和认证器验证码确认授权。"
        : "请核对操作和目标，输入认证器验证码确认授权。";
      form.hidden = false;
    } catch {
      status.textContent = "无法读取这次确认请求，请返回身份管理重新发起。";
    }
  }

  async function confirm(csrf) {
    const body = JSON.stringify({ totpCode: totp.value, currentPassword: password.value || null });
    form.reset();
    form.hidden = true;
    status.textContent = "正在验证授权。";
    try {
      const response = await fetch(path + "/confirm", {
        method: "POST", headers: { ...headers, "Content-Type": "application/json", RequestVerificationToken: csrf },
        cache: "no-store", redirect: "error", body,
      });
      if (!response.ok) throw new Error();
      const { location: next } = await response.json();
      const destination = new URL(next);
      if (destination.origin !== "https://account.pandacloud.cc" ||
          destination.pathname !== "/admin/identity/confirm" || destination.search) throw new Error();
      location.replace(destination.href);
    } catch {
      status.textContent = "未能完成授权，请返回身份管理核对状态后重新发起。";
    }
  }
})();
