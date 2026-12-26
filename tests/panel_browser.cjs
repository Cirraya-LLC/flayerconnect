// Optional end-to-end checks. Playwright is not required to run the panel.
const { chromium } = require("playwright");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const readline = require("node:readline");
const path = require("node:path");
const assert = require("node:assert/strict");

const os = require("node:os");
const fs = require("node:fs/promises");
const net = require("node:net");

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

async function unusedPorts() {
  const a = net.createServer(),
    b = net.createServer();
  try {
    // Allocate both ports before releasing either of them.
    return [await listen(a), await listen(b)];
  } finally {
    for (const server of [a, b]) if (server.listening) server.close();
  }
}

async function exchange(socket, text) {
  socket.write(text);
  const [data] = await once(socket, "data");
  assert.equal(data.toString(), text);
}

async function checkLiveServices(page, view, ready, checkWidth, widths, dest, echo) {
  await view("services");
  await page.locator('[data-command="tunnel-services"]').click();
  await page.waitForSelector("#service-catalog[open]");
  await ready();
  const selected = () => page.inputValue("#service-list");
  const count = (n) =>
    page.waitForFunction(
      (size) => document.querySelectorAll("#service-list option").length === size,
      n,
    );
  const apply = async () => {
    await page.locator("#service-apply").click();
    await page.locator("#dialog[open] #confirm").click();
    await ready();
  };
  await count(1);
  const first = await selected();
  assert(await page.locator("#service-remove").isDisabled());
  await page.locator("#service-add").click();
  const [port, offline] = await unusedPorts();
  await page.fill("#s-port", String(port));
  await page.fill("#s-destination", String(offline));
  await page.fill("#s-sources", "127.0.0.1/32");
  await page.selectOption("#s-policy", "best");
  await page.fill("#s-allowed", "2");
  await page.locator("#service-options-name").click();
  await page.fill("#service-upload", "200");
  await page.fill("#service-download", "300");
  await page.fill("#service-source_rate", "100");
  await page.fill("#service-backups", "127.0.0.1:" + dest);
  for (const width of [320, 390, 768, 1280]) await checkWidth(width);
  await apply();
  await count(2);
  await echo("first after add");
  const second = await selected();
  assert(second && second !== first);
  assert((await page.innerText("#service-detail")).includes("127.0.0.1:" + dest));

  // Only the backup answers on this service. A rate edit keeps both flows.
  const peer = net.createConnection(port, "127.0.0.1");
  try {
    peer.setTimeout(15000, () => peer.destroy(new Error("backup echo timed out")));
    await once(peer, "connect");
    await exchange(peer, "backup");
    for (const width of widths) await checkWidth(width);
    await checkWidth(1280);
    await page.locator("#service-list").press("Enter");
    assert.equal(await page.inputValue("#s-policy"), "best");
    assert.equal(await page.inputValue("#s-allowed"), "2");
    assert.equal(await page.inputValue("#service-upload"), "200");
    await page.fill("#service-upload", "220");
    await page.fill("#service-source_rate", "");
    await apply();
    await page.waitForFunction(() =>
      document.querySelector("#service-detail").textContent.includes("220"),
    );
    await echo("first after edit");
    await exchange(peer, "backup after edit");
    assert.equal(await selected(), second);
    await page.locator("#service-remove").click();
    await page.locator("#dialog[open] #confirm").click();
    await ready();
    await count(1);
    assert.equal(await selected(), first);
    assert(await page.locator("#service-remove").isDisabled());
    await echo("first after removal");
  } finally {
    peer.destroy();
  }
  await page.locator("#service-catalog [data-dismiss]").click();
  await view("paths");
  await page.waitForSelector("#ip-options");
}

async function verify(demo, root) {
  const executable = process.argv[2] || "build/flayer";
  const app = spawn(
    executable,
    ["gui", "--no-open", ...(demo ? ["--demo"] : ["--sessions", root])],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  let browser;
  try {
    const output = readline.createInterface({ input: app.stdout });
    const first = await output[Symbol.asyncIterator]().next();
    assert(!first.done, "demo failed to start");
    const url = first.value;
    const host = new URL(url).origin;
    browser = await chromium.launch({ headless: true, args: ["--no-proxy-server"] });
    const page = await browser.newPage({ locale: "zh-CN", viewport: { width: 1440, height: 960 } });
    const errors = [];
    const external = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") errors.push(message.text().slice(0, 120));
    });
    await page.route("**/*", (route) => {
      if (new URL(route.request().url()).origin === host) return route.continue();
      external.push(route.request().resourceType());
      return route.abort();
    });
    page.setDefaultTimeout(9500);
    await page.goto(url);
    await page.waitForSelector(demo ? "tr[data-id='1']" : "#tunnel-form");
    assert.equal(new URL(page.url()).hash, "");
    if (demo) assert.equal(await page.locator("#nodes option").count(), 6);
    if (demo) assert.equal(await page.locator("#view tbody tr").count(), 2);
    const click = async (name) => page.getByRole("button", { name, exact: true }).click();
    const visible = async (text) =>
      page
        .locator("#layout")
        .getByText(text, { exact: false })
        .filter({ visible: true })
        .first()
        .waitFor();
    const capture = async (name) => {
      if (process.env.SNAPSHOTS)
        await page.locator("#window").screenshot({
          path: path.join(process.env.SNAPSHOTS, name + ".png"),
        });
    };
    async function checkWidth(width) {
      await page.setViewportSize({ width, height: width < 640 ? 860 : 950 });
      await page.waitForFunction(
        () => document.documentElement.scrollWidth <= window.innerWidth + 1,
      );
      const rectangles = await page.evaluate(() =>
        [...document.querySelectorAll("button")]
          .filter(
            (b) =>
              b.offsetWidth &&
              b.offsetHeight &&
              (!document.querySelector("dialog[open]") || b.closest("dialog")),
          )
          .filter(
            (b) =>
              b.getBoundingClientRect().right > window.innerWidth + 2 ||
              b.getBoundingClientRect().left < 0,
          )
          .map((b) => b.textContent.trim()),
      );
      assert.deepEqual(rectangles, [], "off-screen controls at " + width);
    }

    const language = async (lang) => {
      const update = page.waitForResponse(
        (r) => r.url().includes("/api/state?") && r.request().headers()["accept-language"] === lang,
      );
      await page.selectOption("#language", lang);
      await update;
      assert.equal(await page.locator("html").getAttribute("lang"), lang);
      assert.equal(
        await page.title(),
        lang === "en" ? "FlayerConnect Settings" : "FlayerConnect 配置",
      );
    };
    const englishView = async () => {
      const text = await page.locator("#layout").innerText();
      assert.doesNotMatch(text, /\p{Script=Han}/u);
    };
    const widths = [2560, 1280, 1120, 1024, 840, 781, 768, 680, 430, 390, 360, 320];
    const view = async (key) => {
      const tree = page.locator('#tree [data-view="' + key + '"]>span');
      if (await tree.isVisible()) await tree.click();
      else await page.selectOption("#category", key);
      await page.waitForFunction((k) => document.querySelector("#category").value === k, key);
    };
    const ready = async () => page.waitForFunction(() => !document.body.hasAttribute("aria-busy"));
    await view("network");
    await visible("系统网卡");
    const local = page.locator("tr[data-interface]").filter({ hasText: "回环" }).first();
    await local.click();
    assert.equal(await local.getAttribute("aria-selected"), "true");
    await page.locator("#view .graph").waitFor();
    await visible("接收丢弃");
    await language("en");
    await visible("Network interfaces");
    await englishView();
    assert.equal(await page.locator('tr[data-interface][aria-selected="true"]').count(), 1);
    await language("zh-CN");
    for (const width of widths) {
      await checkWidth(width);
      if (!demo && (width === 390 || width === 1120)) await capture("network-" + width);
    }
    await checkWidth(1440);
    if (!demo) {
      await view("experiment");
      await visible("30 ms 快线");
      await click("对照 TCP");
      await visible("停止实验");
      await ready();
      await click("停止实验");
      await visible("已停止");
      await ready();
      await click("对照 UDP");
      await visible("停止实验");
      await view("network");
      await visible("系统网卡");
      await view("experiment");
      await page.waitForFunction(
        () => document.querySelector("#view [role=status]")?.textContent.includes("已完成"),
        null,
        { timeout: 42000 },
      );
      assert.equal(await page.locator(".experiment-bar").count(), 8);
      await visible("两路合计");
      await visible("客户回显最长间隔");
      await visible("目标收包最长间隔");
      await visible("本次省流补发的备路用量");
      await language("en");
      await visible("Economy used");
      await englishView();
      await language("zh-CN");
      await visible("未回显");
      for (const width of widths) {
        await checkWidth(width);
        if (width === 390 || width === 1120 || width === 320) await capture("experiment-" + width);
      }
      await checkWidth(1440);
    }
    await view(demo ? "paths" : "tunnel");
    if (demo) {
      const live = async (count) =>
        page.waitForFunction(
          (n) =>
            document.querySelector(".figure-caption")?.innerText.includes("可用 " + n + " / 2"),
          count,
        );
      await live(2);
      await capture("classic");
      await click("校验 8 次");
      await visible("8 次校验通过");
      await click("停用入口 A");
      await click("确认停止");
      await visible("恢复入口 A");
      await live(1);
      await page.waitForSelector(".diagram .offline");
      await click("校验 8 次");
      await visible("校验通过，后端连接 1 条");
      await capture("outage");
      await click("恢复入口 A");
      await live(2);
      await click("完整拓扑");
      await visible("接入端的路径拓扑");
      await capture("topology");
      await page.locator('[data-route="2"] text.state').click();
      await page.waitForSelector('[data-id="2"][aria-selected="true"]');
      await page.keyboard.press("ArrowUp");
      await page.waitForSelector('[data-id="1"][aria-selected="true"]');
      const cost = page.locator('input[name="penalty"]');
      await cost.fill("42");
      await language("en");
      await visible("Path settings · Access");
      assert.equal(await cost.inputValue(), "42");
      assert(await page.locator("#apply").isEnabled());
      await englishView();
      for (const width of widths) await checkWidth(width);
      await checkWidth(1120);
      await capture("path-settings-en");
      await language("zh-CN");
      await cost.focus();
      const stamp = await page.locator("#process-line").textContent();
      await page.waitForFunction(
        (prev) => document.querySelector("#process-line")?.textContent !== prev,
        stamp,
      );
      assert.equal(await cost.inputValue(), "42");
      assert.equal(await cost.evaluate((el) => document.activeElement === el), true);
      await page.locator('input[name="weight"]').fill("3");
      await page.locator('input[name="standby"]').check();
      await page.keyboard.press("Control+Enter");
      await visible("线路设置已生效");
      await ready();
      await page.waitForFunction(() =>
        document.querySelector('[data-id="1"]')?.innerText.includes("备用"),
      );
      await click("重载配置");
      await visible("已重载配置");
      await ready();
      await page.reload();
      await page.waitForSelector("tr[data-id]");
      assert.equal(await cost.inputValue(), "42");
      await page.locator('input[name="standby"]').uncheck();
      await click("应用");
      await visible("线路设置已生效");
      await ready();
      await page.keyboard.press("Alt+c");
      await page.keyboard.press("ArrowDown");
      await visible("活跃会话");
      await visible("双发");
      await capture("services");
      await view("diagnosis");
      await visible("故障预演");
      await visible("原路仍通");
      for (const width of widths) {
        await checkWidth(width);
        if ([390, 1120].includes(width)) await capture("diagnosis-" + width);
      }
      await checkWidth(1120);
      await view("traffic");
      await page.waitForSelector("svg.graph");
      await capture("rates");
      await view("paths");
      await page.locator('tr[data-id="1"]').click();
      await page.locator("#quota-open").click();
      const quota = page.locator("#quota-dialog");
      await quota.waitFor();
      const field = (name) => quota.locator('[name="' + name + '"]');
      await field("package").fill("monthly");
      await field("limit").fill("1TB");
      await field("used").fill("600GB");
      await field("reserve").fill("20GB");
      await field("direction").selectOption("tx");
      await field("day").fill("15");
      await field("offset").fill("+08:00");
      for (const width of [320, 390, 768, 1120]) await checkWidth(width);
      if (process.env.SNAPSHOTS)
        await quota.screenshot({ path: path.join(process.env.SNAPSHOTS, "allowance.png") });
      await field("reserve").fill("2TB");
      await page.locator("#quota-save").click();
      await page.waitForSelector("#quota-error");
      await field("reserve").fill("20GB");
      await field("used").fill("980GB");
      await page.locator("#quota-save").click();
      await quota.waitFor({ state: "hidden" });
      await live(1);
      await click("校验 8 次");
      await visible("校验通过，后端连接 1 条");
      await view("traffic");
      await visible("已暂停");
      await page.waitForSelector(".quota-item progress");
      await view("diagnosis");
      await visible("流量包暂停");
      await visible("没有接替线路");
      await language("en");
      await visible("without a route");
      await englishView();
      await language("zh-CN");
      await visible("没有接替线路");
      await capture("diagnosis-quota");
      await view("traffic");
      await checkWidth(320);
      await checkWidth(1120);
      await click("调整…");
      await quota.waitFor();
      assert.equal(await field("used").inputValue(), "");
      assert.equal(await field("offset").inputValue(), "+08:00");
      await field("limit").fill("2TB");
      await page.locator("#quota-save").click();
      await quota.waitFor({ state: "hidden" });
      await visible("生效中");
      await capture("allowance-active");
      await click("调整…");
      await quota.waitFor();
      await page.locator("#quota-remove").click();
      await page.locator("#confirm").click();
      await quota.waitFor({ state: "hidden" });
      await view("paths");
      await live(2);
      await view("events");
      await visible("进程已就绪");
      await view("paths");
      for (const width of widths) {
        await checkWidth(width);
        if (width === 390 || width === 768) await capture("classic-" + width);
      }
      await page.selectOption("#nodes", "origin");
      await visible("业务端的线路设置");
      await view("services");
      await visible("活跃会话");
      await checkWidth(320);
      await view("hardware");
      await visible("选路指令集");
    } else {
      await language("en");
      await page.reload();
      await page.waitForSelector("#tunnel-form");
      assert.equal(await page.inputValue("#language"), "en");
      await visible("Tunnel settings");
      assert.equal(await page.inputValue("#t-policy"), "auto");
      const policies = [
        ["game", "游戏优先", "Gaming"],
        ["bandwidth", "极速带宽", "High bandwidth"],
        ["stable", "极致稳定", "Maximum stability"],
        ["cost", "最低成本", "Lowest cost"],
        ["economy", "省流补发", "Economy"],
        ["best", "自动优选", "Best path"],
        ["adaptive", "自适应双发", "Adaptive duplication"],
        ["duplicate", "持续双发", "Always duplicate"],
        ["stripe", "按权重分流", "Weighted split"],
        ["auto", "自动智能", "Smart routing"],
      ];
      const checkPolicies = async (english) => {
        const notes = new Set();
        for (const [value, zh, en] of policies) {
          await page.selectOption("#t-policy", value);
          assert.equal(await page.textContent("#t-policy option:checked"), english ? en : zh);
          const note = await page.innerText("#t-policy-note");
          assert.match(note, english ? /^[^\p{Script=Han}]+$/u : /\p{Script=Han}/u, value);
          notes.add(note);
        }
        assert.equal(notes.size, policies.length, "repeated policy explanation");
      };
      await checkPolicies(true);
      await englishView();
      await capture("tunnel-en");
      for (const width of widths) await checkWidth(width);
      await click("Add…");
      assert.match(await page.innerText("#address-dialog"), /Capacity \(kbit\/s\)/);
      assert.match(await page.innerText("#address-dialog"), /Relative cost/);
      await page.fill("#ip-exit", "127.0.0.1,::1");
      await page.fill("#ip-port", "65535");
      await page.locator("#address-dialog button.default").click();
      await page
        .locator("#ip-error")
        .filter({ hasText: "For 2 paths, use a starting port from 1 to 65533." })
        .waitFor();
      await page.keyboard.press("Escape");
      await language("zh-CN");
      assert.match(await page.innerText("#t-policy-note"), /发送需求/);
      await checkPolicies(false);
      await checkWidth(1280);
      await capture("tunnel");
      assert.equal(await page.inputValue("#t-cipher"), "xchacha20-poly1305");
      const deviceKeys = await page.isVisible("#t-key-options");
      if (deviceKeys) {
        assert.equal(await page.inputValue("#t-auth"), "psk");
        await page.selectOption("#t-auth", "device");
        assert(await page.isEnabled("#t-rekey"));
        assert(await page.isDisabled('#t-cipher option[value="none"]'));
        await page.fill("#t-rekey", "4");
        assert(!(await page.locator("#t-rekey").evaluate((el) => el.validity.valid)));
        await page.fill("#t-rekey", "5");
        await language("en");
        await englishView();
        assert.match(await page.innerText("#t-key-options"), /Rotation interval/);
        await language("zh-CN");
        await page.selectOption("#t-auth", "psk");
        assert(await page.isDisabled("#t-rekey"));
      }
      for (const width of widths) await checkWidth(width);
      await capture("tunnel-mobile");
      assert.match(await page.innerText("#t-selected"), /权重 1/);
      await checkWidth(1320);
      await view("session");
      await capture("saved");
      const server = net.createServer((s) => s.pipe(s));
      const openPort = net.createServer();
      const port = await listen(openPort),
        dest = await listen(server);
      openPort.close();
      try {
        await page.fill("[name=port]", String(port));
        await page.fill("[name=destination]", String(dest));
        await click("保存");
        await visible("请先输入会话名称");
        await language("en");
        await visible("Enter a session name first.");
        await language("zh-CN");
        await visible("请先输入会话名称");
        await page.fill("#session-name", "文件测试");
        await view("limits");
        await page.locator('[name="max-flows"]').fill("250");
        await click("保存");
        await visible("已保存 文件测试");
        await ready();
        await capture("saved-full");
        await page.reload();
        await page.waitForSelector("#tunnel-form");
        await view("session");
        await page.waitForSelector("#quick");
        await page.selectOption("#saved", "文件测试");
        await click("载入");
        await visible("已载入 文件测试");
        await ready();
        assert.equal(await page.inputValue("[name=port]"), String(port));
        assert.equal(await page.inputValue('[name="max-flows"]'), "250");
        for (const width of widths) await checkWidth(width);
        await capture("quick-mobile");
        await page.locator("[name=destination]").press("Enter");
        await visible("端口映射");
        await page.waitForSelector(".mapping svg");
        const sock = net.createConnection(port, "127.0.0.1");
        try {
          sock.setTimeout(2500, () => sock.destroy(new Error("mapping timed out")));
          await once(sock, "connect");
          sock.write("FlayerConnect");
          const [reply] = await once(sock, "data");
          assert.equal(reply.toString(), "FlayerConnect");
        } finally {
          sock.destroy();
        }
        await checkWidth(320);
        await checkWidth(1300);
        await capture("live");
        await click("关闭会话");
        await click("确认停止");
        await page.waitForSelector("#tunnel-form");
        await view("session");
        await page.waitForSelector("#quick");
        await page.selectOption("#saved", "文件测试");
        await click("删除");
        await page.locator("#confirm").click();
        await visible("已删除 文件测试");
        await ready();
        await view("tunnel");
        assert.equal(await page.inputValue("#t-policy"), "auto");
        await page.fill("#t-port", String(port));
        await page.fill("#t-destination", String(dest));
        await page.fill("#t-name", "本机双路");
        await click("高级选项…");
        await page.fill("#t-probe", "80");
        await page.locator("#t-options button.default").click();
        await click("编辑…");
        await click("查看本机 IP");
        await page.waitForSelector("#ip-found");
        await page.selectOption("#ip-found", ["127.0.0.1", "::1"]);
        await click("填入入口");
        await click("填入出口");
        await page.fill("#ip-port", "65535");
        await page.locator("#address-dialog button.default").click();
        await page.waitForSelector("#ip-error");
        assert.match(await page.innerText("#ip-error"), /65533/);
        await page.fill("#ip-port", "");
        await page.locator("#address-dialog button.default").click();
        await page.waitForSelector("#address-dialog", { state: "hidden" });
        assert.equal(await page.locator("#t-path-list option").count(), 2);
        await page.selectOption("#t-path-list", "1");
        await click("移除");
        await click("添加…");
        await checkWidth(320);
        await click("查看本机 IP");
        await page.waitForSelector("#ip-found");
        await page.selectOption("#ip-found", "::1");
        await click("填入入口");
        await click("填入出口");
        await page.fill("#ip-weight", "3");
        await page.fill("#ip-capacity", "50000");
        await page.fill("#ip-cost", "8");
        await page.fill("#ip-domain", "ipv6");
        await page.locator("#address-dialog button.default").click();
        await page.waitForSelector("#address-dialog", { state: "hidden" });
        assert.match(await page.innerText("#t-selected"), /权重 3/);
        await checkWidth(1280);
        await capture("tunnel-full");
        await language("en");
        assert.equal(await page.inputValue("#t-name"), "本机双路");
        assert.equal(await page.inputValue("#t-port"), String(port));
        assert.equal(await page.inputValue("#t-destination"), String(dest));
        assert.match(await page.innerText("#t-selected"), /Path 2 .*Weight 3/);
        await click("Edit…");
        assert.equal(await page.inputValue("#ip-capacity"), "50000");
        assert.equal(await page.inputValue("#ip-cost"), "8");
        await page.keyboard.press("Escape");
        await click("Advanced…");
        assert.equal(await page.inputValue("#t-probe"), "80");
        await page.keyboard.press("Escape");
        await language("zh-CN");
        await page.fill("#t-target", "192.0.2.1");
        await click("创建并打开");
        await page.waitForSelector("#dialog[open]");
        assert.match(await page.innerText("#dialog"), /不受隧道加密保护/);
        await page.locator("#dialog button[value=no]").click();
        await ready();
        await page.fill("#t-target", "127.0.0.1");
        await page.selectOption("#t-cipher", "none");
        await click("创建并打开");
        await page.waitForSelector("#dialog[open]");
        await page.locator("#dialog button[value=no]").click();
        await ready();
        assert(!(await page.locator("#t-numbered").isChecked()));
        await page.locator("#t-numbered").check();
        await page.selectOption("#t-cipher", "xchacha20-poly1305");
        if (deviceKeys) {
          await page.selectOption("#t-auth", "device");
          await page.fill("#t-rekey", "5");
        }
        await page.keyboard.press("Control+Enter");
        await page.waitForSelector("#ip-options");
        await page.waitForFunction(() =>
          document.querySelector(".figure-caption")?.textContent.includes("可用 2 / 2"),
        );
        await click("查看 IP");
        await visible("本机 127.0.0.1");
        await click("隐藏 IP");
        assert.equal(await page.locator("#path-endpoints").innerText(), "");
        await page.locator("tr[data-id='2']").click();
        assert.equal(await page.inputValue('[name="capacity"]'), "50000");
        assert.equal(await page.inputValue('[name="cost"]'), "8");
        await page.locator("tr[data-id='1']").click();
        const live = net.createConnection(port, "127.0.0.1");
        try {
          live.setTimeout(15000, () => live.destroy(new Error("tunnel timed out")));
          await once(live, "connect");
          const echo = (text) => exchange(live, text);
          await echo("before");
          await checkLiveServices(page, view, ready, checkWidth, widths, dest, echo);
          await language("en");
          await visible("本机双路 · Entry");
          await click("Show IPs");
          await visible("Local 127.0.0.1");
          await echo("english");
          await language("zh-CN");
          await visible("本机 127.0.0.1");
          await click("隐藏 IP");
          await echo("chinese");
          await click("刷新");
          await ready();
          await capture("ip-active");
          assert(await page.locator('[name="partner"]').isChecked());
          await page.fill('[name="capacity"]', "90000");
          await page.fill('[name="cost"]', "3");
          await page.locator('[name="pinned"]').check();
          await click("应用");
          await page.locator("#confirm").click();
          await visible("线路设置已生效");
          await ready();
          await visible("未选中");
          await echo("pinned");
          await page.selectOption("#nodes", { index: 1 });
          await page.waitForFunction(() =>
            document.querySelector("#title").textContent.includes("出口"),
          );
          assert(await page.locator('[name="pinned"]').isChecked());
          assert.equal(await page.inputValue('[name="capacity"]'), "90000");
          assert.equal(await page.inputValue('[name="cost"]'), "3");
          await page.locator('[name="pinned"]').uncheck();
          await click("应用");
          await visible("线路设置已生效");
          await ready();
          await echo("after");
          await page.locator("tr[data-id='1']").click();
          await click("查看 IP");
          await click("更换 IP…");
          await checkWidth(320);
          assert(await page.locator("#replace-partner").isChecked());
          const reserve = net.createServer();
          const newPort = await listen(reserve);
          reserve.close();
          await once(reserve, "close");
          await page.fill("#replace-local", "127.0.0.1:" + newPort);
          await click("确认更换");
          await visible("地址已更换");
          await ready();
          await click("刷新");
          await ready();
          await page.waitForFunction(() =>
            document.querySelector(".figure-caption")?.textContent.includes("可用 2 / 2"),
          );
          await click("查看 IP");
          await visible("本机 127.0.0.1:" + newPort);
          await click("隐藏 IP");
          await echo("replaced");
          await view("services");
          await visible("自动智能");
          await visible("发送需求");
          await visible("分类变化");
          await visible("补发候选");
          await language("en");
          await visible("Smart routing");
          await visible("Outbound demand");
          await visible("Class changes");
          assert.doesNotMatch(await page.innerText("#view"), /\p{Script=Han}/u);
          await view("traffic");
          await visible("Outbound path metrics");
          await visible("Goodput (kbit/s)");
          await visible("Relative cost");
          await visible("Repairs and acknowledgments");
          await language("zh-CN");
          await visible("发送方向选路指标");
          await visible("有效吞吐 (kbit/s)");
          await visible("随包确认");
          await view("diagnosis");
          await visible("本端发送需求");
          await visible("补发与确认");
          await visible("最近换路");
          await capture("auto-live");
          await language("en");
          await visible("Each end classifies its own traffic.");
          await visible("Repairs and acknowledgments");
          assert.doesNotMatch(await page.innerText("#view"), /\p{Script=Han}/u);
          await language("zh-CN");
          await echo("diagnosed");
          await view("paths");
          await checkWidth(320);
          await checkWidth(1280);
        } finally {
          live.destroy();
        }
        for (let i = 0; i < 2; i++) {
          await click("关闭会话");
          await click("确认停止");
          await ready();
        }
        await page.waitForSelector("#tunnel-form");
        await click("打开…");
        await page.waitForSelector("#stored-role");
        assert.match(await page.innerText("#stored-summary"), /自动智能/);
        if (deviceKeys) assert.match(await page.innerText("#stored-summary"), /每 5 秒轮换/);
        await page.selectOption("#stored-side", "entry");
        await page.locator("#stored-start").click();
        await page.waitForSelector("#ip-options");
        assert.equal(await page.locator("#nodes option").count(), 1);
      } finally {
        server.close();
      }
    }
    assert.deepEqual(external, []);
    assert.deepEqual(errors, []);
    console.log(
      "OK",
      demo
        ? "two gateways, live path editing, topology, samples and keyboard"
        : "saved mappings, encrypted services, backup, rate edit, removal, same TCP flow, reopen",
      "12 widths, no external requests",
    );
  } finally {
    if (browser) await browser.close();
    if (app.exitCode === null) {
      const exit = once(app, "exit");
      app.kill("SIGTERM");
      await exit;
    }
  }
}
async function main() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "flayer-browser-"));
  try {
    for (const mode of [true, false]) await verify(mode, root);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
}
main().catch((error) => {
  console.error(
    String(error.stack)
      .replace(/#[\w-]{40,}/g, "#…")
      .slice(0, 1300),
  );
  process.exitCode = 1;
});
