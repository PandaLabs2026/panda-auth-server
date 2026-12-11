(() => {
  const path = "/account/security/admin-action/rotation";
  const result = new URLSearchParams(location.hash.slice(1)).get("result");
  history.replaceState(history.state, "", path);
  const status = document.getElementById("rotation-status");
  const reveal = document.getElementById("rotation-reveal");
  if (!result || !/^[A-Za-z0-9_-]{1,16384}$/.test(result)) {
    status.textContent = "领取请求无效或已过期。";
    return;
  }

  const headers = { "X-Panda-Admin-Rotation": result };
  void load();

  async function load() {
    try {
      const response = await fetch(path + "/details", { headers, cache: "no-store", redirect: "error" });
      if (!response.ok) throw new Error();
      const { targetId, csrf } = await response.json();
      if (typeof targetId !== "string" || typeof csrf !== "string") throw new Error();
      const client = document.getElementById("rotation-client");
      client.textContent = targetId;
      client.hidden = false;
      status.textContent = "密钥只能领取一次，请在离开前保存。";
      reveal.hidden = false;
      reveal.addEventListener("click", () => void display(csrf), { once: true });
    } catch {
      status.textContent = "无法领取密钥，请返回客户端列表核对轮换结果。";
    }
  }

  async function display(csrf) {
    reveal.hidden = true;
    try {
      const response = await fetch(path + "/reveal", {
        method: "POST", headers: { ...headers, RequestVerificationToken: csrf }, cache: "no-store", redirect: "error",
      });
      if (!response.ok) throw new Error();
      const { clientSecret } = await response.json();
      if (typeof clientSecret !== "string" || !clientSecret) throw new Error();
      const secret = document.getElementById("rotation-secret");
      secret.value = clientSecret;
      secret.hidden = false;
      document.getElementById("rotation-secret-label").hidden = false;
      secret.focus();
      secret.select();
      // Clearing on pagehide also prevents a restored browser history entry from revealing it again.
      window.addEventListener("pagehide", () => { secret.value = ""; secret.hidden = true; }, { once: true });
      status.textContent = "请将新密钥保存到受保护的位置。";
    } catch {
      status.textContent = "密钥已领取、请求已过期或无法确认结果。请返回客户端列表核对。";
    }
  }
})();
