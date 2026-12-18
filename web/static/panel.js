(function () {
  "use strict";

  const panelEl = document.getElementById("debian-panel");
  const ttyShellEl = document.getElementById("tty-shell");
  if (!panelEl) return;

  const pageTitleEl = document.getElementById("dp-page-title");
  const clockEl = document.getElementById("dp-clock");
  const cpuValEl = document.getElementById("dp-cpu-val");
  const cpuBarEl = document.getElementById("dp-cpu-bar");
  const memValEl = document.getElementById("dp-mem-val");
  const memBarEl = document.getElementById("dp-mem-bar");
  const memSubEl = document.getElementById("dp-mem-sub");
  const loadValEl = document.getElementById("dp-load-val");
  const loadBarEl = document.getElementById("dp-load-bar");
  const netValEl = document.getElementById("dp-net-val");
  const logPreEl = document.getElementById("dp-log-pre");

  const termScreenEl = document.getElementById("dp-term-screen");
  const termOutEl = document.getElementById("dp-term-out");
  const termFormEl = document.getElementById("dp-term-form");
  const termInputEl = document.getElementById("dp-term-input");
  const termClearBtn = document.getElementById("dp-term-clear");
  const quickTermBtn = document.getElementById("dp-quick-term");

  const TAB_TITLES = {
    overview: "系统概览",
    terminal: "系统终端",
    services: "系统服务",
    storage: "存储与网络",
    logs: "系统日志",
  };

  function switchTab(tab) {
    if (!TAB_TITLES[tab]) tab = "overview";
    panelEl.querySelectorAll(".dp-nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.dpTab === tab);
    });
    panelEl.querySelectorAll(".dp-view").forEach((v) => {
      v.classList.toggle("active", v.id === "dp-view-" + tab);
    });
    if (pageTitleEl) pageTitleEl.textContent = TAB_TITLES[tab];
    if (tab === "terminal" && termInputEl) {
      setTimeout(() => termInputEl.focus(), 40);
    }
  }

  panelEl.querySelectorAll(".dp-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.dpTab));
  });
  panelEl.querySelectorAll("[data-dp-goto]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.dpGoto));
  });
  if (quickTermBtn) {
    quickTermBtn.addEventListener("click", () => switchTab("terminal"));
  }

  function updateClockAndMetrics() {
    const now = new Date();
    if (clockEl) {
      clockEl.textContent = now.toTimeString().slice(0, 8);
    }
    const cpu = +(4.2 + Math.random() * 5.8).toFixed(1);
    const memMiB = Math.round(406 + Math.random() * 24);
    const memPct = +((memMiB / 2048) * 100).toFixed(1);
    const load = +(0.04 + Math.random() * 0.14).toFixed(2);
    const rx = (0.4 + Math.random() * 3.1).toFixed(1);
    const tx = (0.3 + Math.random() * 1.9).toFixed(1);

    if (cpuValEl) cpuValEl.textContent = cpu + "%";
    if (cpuBarEl) cpuBarEl.style.width = Math.min(100, cpu * 2.2) + "%";
    if (memValEl) memValEl.textContent = memPct + "%";
    if (memBarEl) memBarEl.style.width = memPct + "%";
    if (memSubEl) memSubEl.textContent = `${memMiB} MiB / 2.0 GiB · Swap 0 B`;
    if (loadValEl) loadValEl.textContent = load.toFixed(2);
    if (loadBarEl) loadBarEl.style.width = Math.min(100, Math.round(load * 80)) + "%";
    if (netValEl) netValEl.textContent = `↓ ${rx} KB/s · ↑ ${tx} KB/s`;
  }

  function fillLogs() {
    if (!logPreEl) return;
    const d = new Date();
    const mon = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"][d.getUTCMonth()];
    const day = String(d.getUTCDate()).padStart(2, "0");
    const ts = (minAgo) => {
      const t = new Date(d.getTime() - minAgo * 60000);
      return `${mon} ${day} ${t.toISOString().slice(11, 19)}`;
    };
    logPreEl.textContent = [
      `${ts(184)} debian systemd[1]: Starting Daily apt download activities...`,
      `${ts(183)} debian systemd[1]: apt-daily.service: Deactivated successfully.`,
      `${ts(120)} debian systemd[1]: Started Run anacron jobs.`,
      `${ts(64)} debian systemd-timesyncd[412]: Contacted time server 162.159.200.1:123 (0.debian.pool.ntp.org).`,
      `${ts(41)} debian caddy[814]: {"level":"info","msg":"tls.cache.maintenance","status":"healthy"}`,
      `${ts(19)} debian CRON[2491]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)`,
      `${ts(6)} debian systemd-journald[298]: Runtime journal (/run/log/journal) is currently using 16.0M.`,
      `${ts(1)} debian systemd[1]: Started Session console monitor.`,
    ].join("\n");
  }

  // Embedded decoy bash terminal
  function termPrint(text, cls) {
    if (!termOutEl) return;
    const div = document.createElement("div");
    div.className = "dp-term-line" + (cls ? " " + cls : "");
    div.textContent = text;
    termOutEl.appendChild(div);
    if (termScreenEl) termScreenEl.scrollTop = termScreenEl.scrollHeight;
  }

  function resetPanelTerminal() {
    if (!termOutEl) return;
    termOutEl.innerHTML = "";
    termPrint("Debian GNU/Linux 13 (trixie) — Web Console", "dim");
    termPrint("Linux debian 6.12.17-amd64 #1 SMP PREEMPT_DYNAMIC x86_64", "dim");
    termPrint("Type 'help' for common shell utilities.", "dim");
    termPrint("");
  }

  function enterVault() {
    panelEl.classList.add("hidden");
    if (ttyShellEl) ttyShellEl.classList.remove("hidden");
    resetPanelTerminal();
    if (typeof window.__enterVaultTerminal === "function") {
      window.__enterVaultTerminal();
    }
  }

  window.__returnToDebianPanel = function () {
    if (ttyShellEl) ttyShellEl.classList.add("hidden");
    const bg = document.getElementById("bg-countdown");
    if (bg) bg.classList.add("hidden");
    panelEl.classList.remove("hidden");
    document.title = "Debian 13 — 系统管理控制台";
    switchTab("overview");
  };

  if (termFormEl && termInputEl) {
    termFormEl.addEventListener("submit", (e) => {
      e.preventDefault();
      const raw = termInputEl.value;
      termInputEl.value = "";
      termPrint("root@debian:~# " + raw);
      const cmd = raw.trim();
      const lower = cmd.toLowerCase();
      if (!cmd) return;

      if (lower === "ageis" || lower === "aegis") {
        enterVault();
        return;
      }

      switch (lower) {
        case "clear":
          resetPanelTerminal();
          break;
        case "help":
          termPrint("Built-in utilities: ls, pwd, whoami, id, uname -a, uptime, free -h, df -h, ps, date, cat /etc/os-release, clear", "dim");
          break;
        case "ls":
        case "ll":
          termPrint("backups  docker-compose.yml  scripts  sysinfo.log");
          break;
        case "pwd":
          termPrint("/root");
          break;
        case "whoami":
          termPrint("root");
          break;
        case "id":
          termPrint("uid=0(root) gid=0(root) groups=0(root)");
          break;
        case "uname":
          termPrint("Linux");
          break;
        case "uname -a":
          termPrint("Linux debian 6.12.17-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.17-1 x86_64 GNU/Linux");
          break;
        case "uptime":
          termPrint(" 06:38:12 up 42 days, 11:28,  1 user,  load average: 0.08, 0.11, 0.09");
          break;
        case "free":
        case "free -h":
          termPrint("               total        used        free      shared  buff/cache   available");
          termPrint("Mem:           2.0Gi       418Mi       912Mi       4.0Mi       718Mi       1.4Gi");
          termPrint("Swap:             0B          0B          0B");
          break;
        case "df":
        case "df -h":
          termPrint("Filesystem      Size  Used Avail Use% Mounted on");
          termPrint("/dev/vda1        40G  4.8G   34G  12% /");
          termPrint("/dev/vda15      124M   12M  113M  10% /boot/efi");
          break;
        case "date":
          termPrint(new Date().toUTCString());
          break;
        case "cat /etc/os-release":
          termPrint('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"');
          termPrint('NAME="Debian GNU/Linux"');
          termPrint('VERSION_ID="13"');
          termPrint('ID=debian');
          break;
        case "ps":
        case "ps aux":
          termPrint("  PID TTY          TIME CMD");
          termPrint("    1 ?        00:00:14 systemd");
          termPrint("  412 ?        00:00:03 systemd-timesyn");
          termPrint("  778 ?        00:00:05 sshd");
          termPrint("  814 ?        00:01:22 caddy");
          termPrint(" 3102 pts/0    00:00:00 bash");
          break;
        default:
          termPrint(`bash: ${cmd.split(/\s+/)[0]}: command not found`, "err");
      }
    });
  }

  if (termClearBtn) {
    termClearBtn.addEventListener("click", () => {
      resetPanelTerminal();
      if (termInputEl) termInputEl.focus();
    });
  }
  if (termScreenEl && termInputEl) {
    termScreenEl.addEventListener("click", () => {
      if (window.getSelection().toString() === "") termInputEl.focus();
    });
  }

  resetPanelTerminal();
  fillLogs();
  updateClockAndMetrics();
  setInterval(updateClockAndMetrics, 3000);
})();
