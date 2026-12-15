"use strict";

// The editor holds a draft only. No key material is present in the browser.
const cipherLabels = localLabels({
  "xchacha20-poly1305": "XChaCha20-Poly1305",
  "xsalsa20-poly1305": "XSalsa20-Poly1305",
  "aes-256-gcm": "AES-256-GCM",
  none: "明文，仅认证",
});
const policyNotes = localLabels({
  auto: "各会话按发送需求选路。交互优先低延迟，持续传输优先带宽。",
  game: "优先低延迟、低抖动的线路。线路不稳时可短暂双发。",
  bandwidth: "优先高吞吐线路，条件合适时可多路分流。",
  stable: "尽量通过两条独立线路双发，会增加流量。",
  cost: "优先使用相对成本低的线路。可在编辑线路时设置成本。",
  economy: "平时单路发送，缺包时按需补发。",
  best: "按线路质量选择一条主路。",
  adaptive: "线路不稳时短暂双发。",
  duplicate: "持续双发会增加流量。",
  stripe: "按设置的权重在多条线路上分配流量。",
});
function tunnelEditor() {
  const t = (name) => byId("t-" + name);
  const ip = (name) => byId("ip-" + name);
  const form = byId("tunnel-form");
  const editor = byId("address-dialog");
  const advanced = t("options");
  const stored = byId("stored-dialog");
  const list = t("path-list");
  const fields = [
    "entry",
    "exit",
    "weight",
    "use",
    "domain",
    "port",
    "entry_port",
    "capacity",
    "cost",
  ];
  const basic = ["listen", "port", "target", "destination", "protocol", "cipher", "policy", "pin"];
  const blank = (host) => ({
    entry: host,
    exit: host,
    weight: "1",
    capacity: "",
    cost: "",
    use: "auto",
    domain: "",
    port: "",
    entry_port: "",
  });
  const local = (host) => host === "::1" || /^127\./.test(host);
  const uses = localLabels({ auto: "自动", standby: "备用", off: "排除" });
  const defaults = () => ({ sources: "", probe: "250", idle: "10000" });
  let paths = [blank("127.0.0.1")],
    options = defaults(),
    index = 0,
    savedInfo;
  const onHost = () =>
    paths.filter((p) => p.use !== "off").every((p) => local(p.entry) && local(p.exit));
  const exposed = () =>
    onHost() &&
    t("cipher").value !== "none" &&
    ["listen", "target"].some((id) => t(id).value.trim() && !local(t(id).value.trim()));
  const scopeNotice = () => tr("两端都在本机，跨机传输的应用数据不受隧道加密保护。请检查 IP 池。");
  function details() {
    put("t-policy-note", policyNotes[t("policy").value]);
    const clear = t("cipher").value === "none";
    t("protection").classList.toggle("warn", clear);
    put(
      "t-protection",
      clear
        ? tr("明文内容可被读取，仍校验报文完整性。")
        : tr("加密范围为入口到出口。应用两侧沿用原协议。"),
    );
    const saving = t("side").value === "save";
    put("create-tunnel", saving ? tr("生成配置") : tr("创建并打开"));
    t("destination-note").classList.toggle("warn", !!exposed());
    put(
      "t-destination-note",
      exposed()
        ? scopeNotice()
        : onHost()
          ? tr("本机回环试用。跨机使用请编辑 IP 池。")
          : tr("生成的私有目录包含密钥。每台机器只需自己的子目录。"),
    );
  }
  function selected() {
    const i = Math.max(0, list.selectedIndex);
    const p = paths[i];
    const label = tr`线路 ${i + 1}　${uses[p.use]}　权重 ${p.weight}　${p.entry} → ${p.exit}`;
    put("t-selected", label);
    t("selected").classList.toggle("long", p.entry.length + p.exit.length > 30);
    list.title = label;
  }
  list.onchange = selected;
  function draw(chosen = 0, pin = t("pin").value) {
    const entries = [["0", tr("自动选择已启用的 IP")]];
    const labels = [];
    paths.forEach((p, i) => {
      const id = String(i + 1);
      const label = `${id}.  ${p.entry} → ${p.exit}`;
      const port = p.port ? `   :${p.port}` : "";
      labels.push([String(i), tr`${label}${port}　${uses[p.use]}　权重 ${p.weight}`]);
      if (p.use !== "off") entries.push([id, tr("固定到 ") + label]);
    });
    setOptions(list, labels, String(chosen));
    setOptions(t("pin"), entries, entries.some(([id]) => id === pin) ? pin : "0");
    t("add").disabled = paths.length >= 32;
    t("remove").disabled = paths.length <= 1;
    selected();
    details();
  }
  function edit(i) {
    index = i;
    const existing = paths[i];
    const row = existing || { ...blank(""), entry: paths.at(-1)?.entry || "" };
    for (const key of fields) ip(key).value = row[key];
    const tcp = t("protocol").value === "tcp";
    ip("entry_port").disabled = tcp;
    if (tcp) ip("entry_port").value = "";
    ip("entry_port").placeholder = tcp ? tr("动态") : tr("回环可留空");
    ip("port").placeholder = tr("回环可留空");
    put("ip-port-note", tcp ? tr("TCP 入口使用动态源端口。") : tr("跨机 UDP 需要两个固定端口。"));
    hidden("ip-error", true);
    hidden("ip-picker", true);
    ip("found").replaceChildren();
    put("address-title", existing ? tr`编辑线路 ${i + 1}` : tr("添加 IP 线路"));
    editor.showModal();
    ip("entry").focus();
    ip("entry").select();
  }
  function fail(message) {
    hidden("ip-error", false);
    put("ip-error", message);
  }
  for (const close of document.querySelectorAll("button[data-dismiss]"))
    close.addEventListener("click", () => close.closest("dialog").close());
  const selectedIndex = () => Math.max(0, list.selectedIndex);
  t("add").onclick = () => edit(paths.length);
  t("modify").onclick = () => edit(selectedIndex());
  list.ondblclick = () => edit(selectedIndex());
  list.onkeydown = (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      edit(selectedIndex());
    }
  };
  t("remove").onclick = () => {
    if (paths.length <= 1) return;
    const i = selectedIndex();
    let pin = Number(t("pin").value);
    paths.splice(i, 1);
    if (pin === i + 1) pin = 0;
    else if (pin > i + 1) pin--;
    draw(Math.min(i, paths.length - 1), String(pin));
  };
  byId("detect-ips").onclick = async () => {
    const button = byId("detect-ips");
    button.disabled = true;
    try {
      const response = await api("action", { action: "ips" });
      if (!editor.open) return;
      const items = response.addresses.map(
        (row) =>
          new Option(`${row.device}　${row.ip}${row.loopback ? tr("（回环）") : ""}`, row.ip),
      );
      if (!items.length) return fail(tr("未找到合适的本机 IP，请手工输入。"));
      ip("found").replaceChildren(...items);
      ip("found").selectedIndex = 0;
      hidden("ip-picker", false);
      hidden("ip-error", true);
      ip("found").focus();
    } catch (e) {
      fail(e.message);
    } finally {
      button.disabled = false;
    }
  };
  for (const target of ["entry", "exit"]) {
    byId("use-" + target).onclick = () => {
      const chosen = [...ip("found").selectedOptions].map((item) => item.value);
      if (!chosen.length) return fail(tr("请先选择一个或多个本机地址。"));
      ip(target).value = [...new Set(chosen)].join(",");
      hidden("ip-error", true);
      ip(target).focus();
    };
  }
  editor.addEventListener("close", () => ip("found").replaceChildren());
  byId("address-form").onsubmit = async (event) => {
    event.preventDefault();
    const button = byId("address-form").querySelector("button.default");
    if (button.disabled) return;
    const row = Object.fromEntries(fields.map((k) => [k, ip(k).value.trim()]));
    const count = Math.max(row.entry.split(/[,，]/).length, row.exit.split(/[,，]/).length);
    const highest = 65535 - 2 * (count - 1);
    if ([row.port, row.entry_port].some((v) => v && (+v < 1 || +v > highest)))
      return fail(tr`添加 ${count} 条线路时，起始端口应在 1 到 ${highest} 之间。`);
    const draft = index;
    button.disabled = true;
    try {
      const result = await api("action", {
        action: "ip-pairs",
        protocol: t("protocol").value,
        row,
      });
      if (!editor.open || draft !== index || fields.some((k) => ip(k).value.trim() !== row[k]))
        return;
      const replacing = index < paths.length;
      const slots = 32 - paths.length + Number(replacing);
      if (result.paths.length > slots) return fail(tr`最多还可填写 ${slots} 对地址。`);
      const expanded = result.paths.map((p) => ({ ...row, ...p }));
      if (expanded.some((p) => !local(p.entry) || !local(p.exit)) && t("side").value === "both")
        t("side").value = "save";
      // Preserve other IDs and any pin when a row expands into multiple addresses.
      paths[index] = expanded[0];
      paths.push(...expanded.slice(1));
      draw(index);
      editor.close();
    } catch (e) {
      fail(e.message);
    } finally {
      button.disabled = false;
    }
  };
  t("more").onclick = () => {
    for (const key in options) t(key).value = options[key];
    t("idle").setCustomValidity("");
    advanced.showModal();
  };
  t("options-form").oninput = () => t("idle").setCustomValidity("");
  t("options-form").onsubmit = (e) => {
    e.preventDefault();
    if (+t("idle").value < +t("probe").value) {
      t("idle").setCustomValidity(tr("空闲间隔应大于或等于探测间隔。"));
      t("idle").reportValidity();
      return;
    }
    for (const key in options) options[key] = t(key).value.trim();
    advanced.close();
  };
  t("side").onchange = details;
  t("cipher").onchange = details;
  t("policy").onchange = details;
  t("target").oninput = details;
  t("listen").oninput = details;
  function showStored(info, open) {
    savedInfo = info;
    put("stored-title", info.name);
    put(
      "stored-summary",
      tr`${info.protocol.toUpperCase()}　${cipherLabels[info.cipher]}　${info.paths} 条线路` +
        (modes[info.policy] ? "　" + modes[info.policy] : ""),
    );
    byId("stored-location").value = info.directory;
    const choices = [];
    if (info.sides.length === 2) choices.push(["both", tr("本机两端")]);
    if (info.sides.includes("entry")) choices.push(["entry", tr("仅入口")]);
    if (info.sides.includes("exit")) choices.push(["exit", tr("仅出口")]);
    setOptions(byId("stored-side"), choices, choices[0][0]);
    hidden("stored-role", !open);
    hidden("stored-start", !open);
    stored.showModal();
    if (!open) byId("stored-location").select();
  }
  async function task(fn) {
    if (busy) return;
    busy = true;
    sequence++;
    fetching = false;
    document.body.setAttribute("aria-busy", "true");
    try {
      await fn();
    } catch (e) {
      warn(e);
      await refresh();
    } finally {
      busy = false;
      document.body.removeAttribute("aria-busy");
    }
  }
  const permitPlain = () =>
    ask(
      tr("确认关闭加密？"),
      tr("隧道中的明文可被读取。仍会使用配对密钥验证报文完整性。"),
      tr("使用明文"),
    );
  async function launch(info, side) {
    const result = await api("action", {
      action: "tunnel-open",
      name: info.name,
      side,
      plaintext: info.cipher === "none",
    });
    page = "paths";
    expand(true);
    currentId = 0;
    report(tr("已打开 ") + info.name);
    await refresh(result.name);
  }
  byId("stored-form").onsubmit = (e) => {
    e.preventDefault();
    stored.close();
    task(async () => {
      if (savedInfo.cipher === "none" && !(await permitPlain())) return;
      await launch(savedInfo, byId("stored-side").value);
    });
  };
  for (const id of ["open", "show"]) {
    t(id).onclick = () =>
      task(async () => {
        const info = await api("action", { action: "tunnel-info", name: t("saved").value });
        showStored(info, id === "open");
      });
  }
  form.onsubmit = (event) => {
    event.preventDefault();
    task(async () => {
      const values = { ...options, paths: paths.map((p) => ({ ...p })) };
      for (const key of basic) values[key] = t(key).value.trim();
      if (values.cipher === "none" && !(await permitPlain())) return;
      if (exposed() && !(await ask(tr("仅加密本机回环段？"), scopeNotice(), tr("继续创建"))))
        return;
      const name = t("name").value.trim() || values.protocol + "-" + values.port;
      const side = t("side").value;
      const info = await api("action", {
        action: "tunnel-create",
        values,
        name,
        plaintext: values.cipher === "none",
      });
      await refresh();
      t("saved").value = info.name;
      if (side === "save") {
        report(tr("已创建 ") + info.name);
        showStored(info, false);
      } else {
        try {
          await launch(info, side);
        } catch (e) {
          throw new Error(tr("已保存 ") + name + tr("，打开失败。") + e.message);
        }
      }
    });
  };
  draw();
  return {
    replace(item, id, node) {
      const modal = byId("replace-dialog");
      const localField = byId("replace-local");
      const peerField = byId("replace-peer");
      const sync = byId("replace-partner");
      put("replace-title", tr`更换线路 ${id} 的地址`);
      localField.value = item.local;
      peerField.value = item.peer;
      hidden("replace-sync", !node.partner);
      sync.checked = !!node.partner;
      modal.onclose = () => {
        localField.value = peerField.value = "";
        byId("replace-form").onsubmit = null;
      };
      byId("replace-form").onsubmit = (event) => {
        event.preventDefault();
        const addresses = { local: localField.value.trim(), peer: peerField.value.trim() };
        const params = {
          node: node.name,
          action: "replace-ip",
          revision: node.revision,
          settings: { id },
          addresses,
        };
        if (node.partner && sync.checked) params.partner = node.partner.revision;
        modal.close();
        if (addresses.local === item.local && addresses.peer === item.peer) return;
        task(async () => {
          await api("action", params);
          clearAddresses();
          editKey = "";
          report(tr("地址已更换，等待探测"));
          await refresh(node.name);
        });
      };
      modal.showModal();
      localField.select();
    },
    localize() {
      draw(Math.max(0, list.selectedIndex));
    },
    reset() {
      form.reset();
      options = defaults();
      paths = [blank("127.0.0.1")];
      draw(0, "0");
      t("port").focus();
    },
    paint() {
      const aes = t("cipher").querySelector('[value="aes-256-gcm"]');
      aes.disabled = model.hardware.aes256gcm !== "1";
      aes.textContent = aes.disabled ? tr("AES-256-GCM（本机不支持）") : "AES-256-GCM";
      const names = model.tunnels || [];
      hidden("t-stored", !names.length);
      setOptions(
        t("saved"),
        names.map((n) => [n, n]),
        names.includes(t("saved").value) ? t("saved").value : names[0] || "",
      );
    },
  };
}
