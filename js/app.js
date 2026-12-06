/* ==========================================================================
   通信・ネットワークプロトコル視覚化図鑑（Network Protocol Atlas）
   メインアプリケーションコントローラー
   ========================================================================== */
(function () {
  "use strict";

  const { PROTOCOLS, OSI_LAYERS, QUIZ_QUESTIONS } = window.PROTOCOL_ATLAS_DATA;

  const state = {
    category: "all",
    protocolId: PROTOCOLS[0].id,
    stepIndex: 0,
    isPlaying: false,
    playTimer: null,
    speed: 1,
    showWiretap: true,
    showDecrypted: false,
    activeOsiId: OSI_LAYERS[0].id,
    quizIndex: 0,
    quizScore: 0,
    quizAnswered: false,
    quizFinished: false
  };

  let visualizer = null;

  /* ------------------------------------------------------------------------
     DOM Helpers
     ------------------------------------------------------------------------ */
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function showToast(message) {
    const toast = $("toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add("is-visible");
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => toast.classList.remove("is-visible"), 2200);
  }

  function getCurrentProtocol() {
    return PROTOCOLS.find((p) => p.id === state.protocolId) || PROTOCOLS[0];
  }

  /* ------------------------------------------------------------------------
     Theme Management
     ------------------------------------------------------------------------ */
  function initTheme() {
    const saved = (() => {
      try {
        return localStorage.getItem("npa_theme");
      } catch (_) {
        return null;
      }
    })();
    const theme = saved === "dark" ? "dark" : "light";
    applyTheme(theme);

    const btn = $("theme-toggle-btn");
    if (btn) {
      btn.addEventListener("click", () => {
        const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
        applyTheme(next);
        try {
          localStorage.setItem("npa_theme", next);
        } catch (_) {}
      });
    }
  }

  function applyTheme(theme) {
    if (theme === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    const sun = $("theme-icon-sun");
    const moon = $("theme-icon-moon");
    if (sun && moon) {
      sun.style.display = theme === "dark" ? "block" : "none";
      moon.style.display = theme === "dark" ? "none" : "block";
    }
  }

  /* ------------------------------------------------------------------------
     Protocol Sidebar Catalog
     ------------------------------------------------------------------------ */
  function renderProtocolList() {
    const container = $("protocol-list");
    const countEl = $("sidebar-protocol-count");
    if (!container) return;

    const filtered =
      state.category === "all"
        ? PROTOCOLS
        : PROTOCOLS.filter((p) => p.category === state.category);

    if (countEl) countEl.textContent = `${filtered.length} 件`;

    container.innerHTML = filtered
      .map((p) => {
        const isActive = p.id === state.protocolId;
        const tagsHtml = (p.badges || [])
          .map((b) => `<span class="mini-tag is-${b.tone}">${escapeHtml(b.text)}</span>`)
          .join("");
        return `
          <button
            type="button"
            class="protocol-item ${isActive ? "is-active" : ""}"
            data-protocol-id="${escapeHtml(p.id)}"
            id="proto-btn-${escapeHtml(p.id)}"
            aria-current="${isActive ? "true" : "false"}"
          >
            <div class="protocol-item-top">
              <span class="protocol-item-name">${escapeHtml(p.name)}</span>
              <span class="protocol-item-steps">${p.steps.length} steps</span>
            </div>
            <div class="protocol-item-sub">${escapeHtml(p.subtitle)}</div>
            <div class="protocol-item-tags">${tagsHtml}</div>
          </button>
        `;
      })
      .join("");

    container.querySelectorAll(".protocol-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectProtocol(btn.getAttribute("data-protocol-id"), true);
      });
    });
  }

  function initCategoryTabs() {
    document.querySelectorAll(".cat-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.category = tab.getAttribute("data-category") || "all";
        document.querySelectorAll(".cat-tab").forEach((t) => {
          t.classList.toggle("is-active", t === tab);
        });
        renderProtocolList();
      });
    });
  }

  /* ------------------------------------------------------------------------
     Protocol Selection & Step Execution
     ------------------------------------------------------------------------ */
  function stopAutoPlay() {
    state.isPlaying = false;
    if (state.playTimer) {
      clearTimeout(state.playTimer);
      state.playTimer = null;
    }
    updatePlayButtonUI();
  }

  function updatePlayButtonUI() {
    const playBtn = $("btn-play");
    if (!playBtn) return;
    playBtn.classList.toggle("is-playing", state.isPlaying);
    playBtn.innerHTML = state.isPlaying
      ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg> 一時停止`
      : `<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="6,4 20,12 6,20"/></svg> 自動再生`;
  }

  function selectProtocol(protocolId, resetStep = true) {
    const found = PROTOCOLS.find((p) => p.id === protocolId);
    if (!found) return;

    stopAutoPlay();
    state.protocolId = found.id;
    state.showDecrypted = false;
    if (resetStep) state.stepIndex = 0;

    renderProtocolList();
    renderStageHeader(found);
    visualizer.loadProtocol(found);
    goToStep(state.stepIndex, false);
  }

  function renderStageHeader(proto) {
    $("stage-rfc").textContent = proto.rfc;
    $("stage-layers").innerHTML = proto.layersTag
      .map((t) => `<span class="mini-tag">${escapeHtml(t)}</span>`)
      .join("");
    $("stage-protocol-title").textContent = proto.name;
    $("stage-protocol-summary").textContent = proto.subtitle;
  }

  function renderTimeline(proto) {
    const wrap = $("step-timeline");
    if (!wrap) return;

    wrap.innerHTML = proto.steps
      .map((s, idx) => {
        const icon =
          s.mode === "encrypt" ? "🔒" : s.mode === "plain" ? "🔓" : s.mode === "auth" ? "🔑" : "🧭";
        const cls = ["timeline-pill"];
        if (idx < state.stepIndex) cls.push("is-done");
        if (idx === state.stepIndex) cls.push("is-current");
        return `
          <button
            type="button"
            class="${cls.join(" ")}"
            data-step-idx="${idx}"
            aria-label="ステップ ${idx + 1}: ${escapeHtml(s.shortLabel)}"
          >
            <span class="timeline-pill-top">
              <span>${String(idx + 1).padStart(2, "0")}</span>
              <span>${icon}</span>
            </span>
            <span class="timeline-pill-label">${escapeHtml(s.shortLabel)}</span>
          </button>
        `;
      })
      .join("");

    wrap.querySelectorAll(".timeline-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        stopAutoPlay();
        goToStep(Number(pill.getAttribute("data-step-idx")));
      });
    });
  }

  function renderStepInspector(proto, step) {
    const total = proto.steps.length;
    $("step-counter-readout").textContent = `Step ${state.stepIndex + 1} / ${total}`;
    $("btn-prev").disabled = state.stepIndex <= 0;
    $("btn-next").disabled = state.stepIndex >= total - 1;

    // Left Explanation Card
    $("step-badge").textContent = `STEP ${state.stepIndex + 1} / ${total}`;
    const secPill = $("step-security-pill");
    secPill.className = `security-pill is-${step.mode || "route"}`;
    secPill.textContent = step.modeLabel || "";

    $("step-heading").textContent = step.title;
    $("step-description").textContent = step.description;

    const insightBox = $("insight-box");
    insightBox.className = `insight-box is-${step.mode || "route"}`;
    $("insight-title").textContent = step.insightTitle || "技術ポイント";
    $("insight-body").textContent = step.insight || "";

    // Dynamic State Table (Routing Table / DNS Cache / TCP Seq / BGP)
    const tableSlot = $("state-table-slot");
    if (step.stateTable) {
      const headers = step.stateTable.headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("");
      const rows = step.stateTable.rows
        .map((r) => {
          const cls = r.highlight ? ` class="is-${r.highlight}"` : "";
          const cells = r.cells.map((c) => `<td>${escapeHtml(c)}</td>`).join("");
          return `<tr${cls}>${cells}</tr>`;
        })
        .join("");
      tableSlot.innerHTML = `
        <div class="state-table-wrap">
          <div class="state-table-title">${escapeHtml(step.stateTable.title)}</div>
          <table class="state-table">
            <thead><tr>${headers}</tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      `;
    } else {
      tableSlot.innerHTML = "";
    }

    // Wiretap Observer Banner
    const wt = $("wiretap-banner");
    if (wt) {
      wt.hidden = !state.showWiretap;
      if (step.wiretap) {
        wt.className = `wiretap-banner ${step.wiretap.exposed ? "is-exposed" : "is-protected"}`;
        $("wiretap-badge").textContent = step.wiretap.exposed
          ? "👁 盗聴者視点：平文露出"
          : "🛡 盗聴者視点：暗号化保護";
        $("wiretap-text").textContent = step.wiretap.summary;
      }
    }

    // Right Packet Layer Inspector
    const hasDecryptable = (step.layers || []).some((l) =>
      (l.fields || []).some((f) => Boolean(f.decrypted))
    );
    const modeBtn = $("payload-mode-btn");
    if (modeBtn) {
      modeBtn.hidden = !hasDecryptable;
      modeBtn.classList.toggle("is-ciphertext", !state.showDecrypted);
      modeBtn.textContent = state.showDecrypted
        ? "🔓 復号後の平文を表示中（切替）"
        : "🔒 通信路上の暗号文を表示中（復号を見る）";
    }

    const stackEl = $("packet-layer-stack");
    stackEl.innerHTML = (step.layers || [])
      .map((l) => {
        const layerCls = ["packet-layer"];
        if (l.encrypted) layerCls.push("is-encrypted");
        if (l.changed) layerCls.push("is-changed");

        const fieldsHtml = (l.fields || [])
          .map((f) => {
            let valText = f.v;
            let valCls = "field-val";
            if (f.decrypted && state.showDecrypted) {
              valText = f.decrypted;
              valCls += " is-diff";
            } else if (f.cipher) {
              valCls += " is-cipher";
            } else if (f.warn) {
              valCls += " is-warn";
            } else if (f.diff) {
              valCls += " is-diff";
            }
            return `
              <div class="packet-field-row">
                <span class="field-key">${escapeHtml(f.k)}</span>
                <span class="${valCls}">${escapeHtml(valText).replace(/\n/g, "<br>")}</span>
              </div>
            `;
          })
          .join("");

        return `
          <div class="${layerCls.join(" ")}">
            <div class="packet-layer-head">
              <span class="layer-badge">
                <span class="layer-num">${escapeHtml(l.layer)}</span>
                <span>${escapeHtml(l.name)}</span>
              </span>
              ${l.encrypted ? `<span>🔒 AEAD保護</span>` : l.changed ? `<span>★ このステップで更新</span>` : ""}
            </div>
            <div class="packet-fields">${fieldsHtml}</div>
          </div>
        `;
      })
      .join("");
  }

  function goToStep(index, scheduleNextIfPlaying = false) {
    const proto = getCurrentProtocol();
    const clamped = Math.max(0, Math.min(proto.steps.length - 1, index));
    state.stepIndex = clamped;
    const step = proto.steps[clamped];

    renderTimeline(proto);
    renderStepInspector(proto, step);

    visualizer.renderStep(step, () => {
      if (state.isPlaying && scheduleNextIfPlaying) {
        if (state.stepIndex < proto.steps.length - 1) {
          const pauseMs = Math.round(1350 / state.speed);
          state.playTimer = setTimeout(() => {
            if (state.isPlaying) goToStep(state.stepIndex + 1, true);
          }, pauseMs);
        } else {
          stopAutoPlay();
          showToast(`${proto.shortName} の全ステップ再生が完了しました`);
        }
      }
    });
  }

  function initPlaybackControls() {
    $("btn-reset").addEventListener("click", () => {
      stopAutoPlay();
      goToStep(0);
    });

    $("btn-prev").addEventListener("click", () => {
      stopAutoPlay();
      if (state.stepIndex > 0) goToStep(state.stepIndex - 1);
    });

    $("btn-next").addEventListener("click", () => {
      stopAutoPlay();
      const proto = getCurrentProtocol();
      if (state.stepIndex < proto.steps.length - 1) {
        goToStep(state.stepIndex + 1);
      }
    });

    $("btn-replay").addEventListener("click", () => {
      stopAutoPlay();
      goToStep(state.stepIndex);
    });

    $("btn-play").addEventListener("click", () => {
      const proto = getCurrentProtocol();
      if (state.isPlaying) {
        stopAutoPlay();
        return;
      }
      state.isPlaying = true;
      updatePlayButtonUI();
      const startIdx = state.stepIndex >= proto.steps.length - 1 ? 0 : state.stepIndex;
      goToStep(startIdx, true);
    });

    $("speed-select").addEventListener("change", (e) => {
      state.speed = Number(e.target.value) || 1;
      visualizer.setSpeed(state.speed);
    });

    const wtBtn = $("wiretap-toggle-btn");
    wtBtn.addEventListener("click", () => {
      state.showWiretap = !state.showWiretap;
      wtBtn.classList.toggle("is-active", state.showWiretap);
      wtBtn.setAttribute("aria-pressed", String(state.showWiretap));
      const proto = getCurrentProtocol();
      renderStepInspector(proto, proto.steps[state.stepIndex]);
    });

    const payloadBtn = $("payload-mode-btn");
    payloadBtn.addEventListener("click", () => {
      state.showDecrypted = !state.showDecrypted;
      const proto = getCurrentProtocol();
      renderStepInspector(proto, proto.steps[state.stepIndex]);
    });

    // Keyboard shortcuts
    document.addEventListener("keydown", (e) => {
      if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) return;
      if (e.key === "ArrowRight") {
        const proto = getCurrentProtocol();
        if (state.stepIndex < proto.steps.length - 1) {
          stopAutoPlay();
          goToStep(state.stepIndex + 1);
        }
      } else if (e.key === "ArrowLeft") {
        if (state.stepIndex > 0) {
          stopAutoPlay();
          goToStep(state.stepIndex - 1);
        }
      } else if (e.key === "r" || e.key === "R") {
        stopAutoPlay();
        goToStep(state.stepIndex);
      }
    });
  }

  /* ------------------------------------------------------------------------
     Section 2: Interactive OSI / TCP-IP Layer Explorer
     ------------------------------------------------------------------------ */
  function renderOsiExplorer() {
    const stackEl = $("osi-stack");
    const detailEl = $("osi-detail-card");
    if (!stackEl || !detailEl) return;

    stackEl.innerHTML = OSI_LAYERS.map((layer) => {
      const active = layer.id === state.activeOsiId;
      const pills = layer.roles
        .map((r) => `<span class="mini-tag is-${r.tone}">${escapeHtml(r.text)}</span>`)
        .join("");
      return `
        <button
          type="button"
          class="osi-btn ${active ? "is-active" : ""}"
          data-osi-id="${escapeHtml(layer.id)}"
        >
          <span class="osi-btn-left">
            <span class="osi-code">${escapeHtml(layer.code)}</span>
            <span>
              <span class="osi-name">${escapeHtml(layer.name)}</span>
              <span class="osi-sub">${escapeHtml(layer.sub)}</span>
            </span>
          </span>
          <span class="osi-role-pills">${pills}</span>
        </button>
      `;
    }).join("");

    stackEl.querySelectorAll(".osi-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeOsiId = btn.getAttribute("data-osi-id");
        renderOsiExplorer();
      });
    });

    const cur = OSI_LAYERS.find((l) => l.id === state.activeOsiId) || OSI_LAYERS[0];
    detailEl.innerHTML = `
      <p class="section-kicker">${escapeHtml(cur.code)}</p>
      <h3>${escapeHtml(cur.name)}</h3>
      <p>${escapeHtml(cur.summary)}</p>
      <div class="osi-compare-grid">
        <div class="osi-fact">
          <div class="osi-fact-label">🔒 暗号化の役割</div>
          <div class="osi-fact-val">${escapeHtml(cur.encryption)}</div>
        </div>
        <div class="osi-fact">
          <div class="osi-fact-label">🧭 ルーティング・転送の役割</div>
          <div class="osi-fact-val">${escapeHtml(cur.routing)}</div>
        </div>
      </div>
      <div class="osi-fact" style="margin-bottom: 14px;">
        <div class="osi-fact-label">🔄 ルータ通過時のヘッダ書き換え</div>
        <div class="osi-fact-val">${escapeHtml(cur.rewrite)}</div>
      </div>
      <div class="osi-protocols-row">
        ${cur.protocols.map((p) => `<span class="osi-proto-chip">${escapeHtml(p)}</span>`).join("")}
      </div>
    `;
  }

  /* ------------------------------------------------------------------------
     Section 3: Protocol Comparison Matrix
     ------------------------------------------------------------------------ */
  function renderProtocolMatrix() {
    const tbody = $("protocol-matrix-body");
    if (!tbody) return;

    tbody.innerHTML = PROTOCOLS.map((p) => `
      <tr>
        <td>
          <span class="matrix-proto-name">${escapeHtml(p.name)}</span>
          <span class="matrix-proto-rfc">${escapeHtml(p.rfc)}</span>
        </td>
        <td class="mono-cell">${escapeHtml(p.transport)}</td>
        <td class="mono-cell">${escapeHtml(p.port)}</td>
        <td>${escapeHtml(p.encryptionSummary)}</td>
        <td>${escapeHtml(p.routingSummary)}</td>
        <td>
          <button type="button" class="jump-sim-btn" data-jump-proto="${escapeHtml(p.id)}">
            ステップ再生 →
          </button>
        </td>
      </tr>
    `).join("");

    tbody.querySelectorAll(".jump-sim-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-jump-proto");
        state.category = "all";
        document.querySelectorAll(".cat-tab").forEach((t) => {
          t.classList.toggle("is-active", t.getAttribute("data-category") === "all");
        });
        selectProtocol(id, true);
        $("visualizer-section").scrollIntoView({ behavior: "smooth" });
      });
    });
  }

  /* ------------------------------------------------------------------------
     Section 4: 10-Question Interactive Protocol Quiz
     ------------------------------------------------------------------------ */
  function renderQuiz() {
    const card = $("quiz-card");
    if (!card) return;

    if (state.quizFinished) {
      const pct = Math.round((state.quizScore / QUIZ_QUESTIONS.length) * 100);
      const rank =
        pct >= 90
          ? "ネットワークマスター級！パケットの挙動を完全に掌握しています。"
          : pct >= 70
          ? "実務エンジニア級！暗号化とルーティングの要点がしっかり定着しています。"
          : "ステップ実行シミュレーターで気になるプロトコルを再確認してみましょう！";

      card.innerHTML = `
        <p class="section-kicker">QUIZ RESULT</p>
        <h3 style="margin:0 0 8px;font-size:22px;">結果：${state.quizScore} / ${QUIZ_QUESTIONS.length} 問正解（${pct}%）</h3>
        <p style="margin:0 0 18px;color:var(--ink-secondary);">${escapeHtml(rank)}</p>
        <button type="button" class="ctrl-btn is-primary" id="quiz-restart-btn">もう一度チャレンジする</button>
      `;
      $("quiz-restart-btn").addEventListener("click", () => {
        state.quizIndex = 0;
        state.quizScore = 0;
        state.quizAnswered = false;
        state.quizFinished = false;
        renderQuiz();
      });
      return;
    }

    const item = QUIZ_QUESTIONS[state.quizIndex];
    const progress = ((state.quizIndex + (state.quizAnswered ? 1 : 0)) / QUIZ_QUESTIONS.length) * 100;

    card.innerHTML = `
      <div class="quiz-progress-row">
        <span class="quiz-counter">QUESTION ${state.quizIndex + 1} / ${QUIZ_QUESTIONS.length}</span>
        <span class="quiz-score">現在の正解数: ${state.quizScore}</span>
      </div>
      <div class="quiz-bar"><div class="quiz-bar-fill" style="width:${progress}%"></div></div>
      <h3 class="quiz-question">${escapeHtml(item.q)}</h3>
      <div class="quiz-options" id="quiz-options">
        ${item.options
          .map(
            (opt, idx) => `
          <button type="button" class="quiz-opt" data-opt-idx="${idx}">
            ${String.fromCharCode(65 + idx)}. ${escapeHtml(opt)}
          </button>
        `
          )
          .join("")}
      </div>
      <div class="quiz-feedback" id="quiz-feedback" hidden></div>
      <div class="quiz-actions">
        <button type="button" class="ctrl-btn" id="quiz-jump-btn" hidden>このプロトコルをアニメで確認 ↑</button>
        <button type="button" class="ctrl-btn is-primary" id="quiz-next-btn" hidden>
          ${state.quizIndex === QUIZ_QUESTIONS.length - 1 ? "結果を見る →" : "次の問題へ →"}
        </button>
      </div>
    `;

    card.querySelectorAll(".quiz-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (state.quizAnswered) return;
        state.quizAnswered = true;
        const chosen = Number(btn.getAttribute("data-opt-idx"));
        const isCorrect = chosen === item.answer;
        if (isCorrect) state.quizScore += 1;

        card.querySelectorAll(".quiz-opt").forEach((b) => {
          const i = Number(b.getAttribute("data-opt-idx"));
          b.disabled = true;
          if (i === item.answer) b.classList.add("is-correct");
          else if (i === chosen) b.classList.add("is-wrong");
        });

        const fb = $("quiz-feedback");
        fb.hidden = false;
        fb.innerHTML = `<strong>${isCorrect ? "✓ 正解！" : "✕ 不正解"}</strong>${escapeHtml(item.explain)}`;

        const jumpBtn = $("quiz-jump-btn");
        jumpBtn.hidden = false;
        jumpBtn.onclick = () => {
          selectProtocol(item.protocolId, true);
          $("visualizer-section").scrollIntoView({ behavior: "smooth" });
        };

        const nextBtn = $("quiz-next-btn");
        nextBtn.hidden = false;
        nextBtn.onclick = () => {
          if (state.quizIndex >= QUIZ_QUESTIONS.length - 1) {
            state.quizFinished = true;
          } else {
            state.quizIndex += 1;
            state.quizAnswered = false;
          }
          renderQuiz();
        };
      });
    });
  }

  /* ------------------------------------------------------------------------
     Mobile Menu Drawer
     ------------------------------------------------------------------------ */
  function initMobileMenu() {
    const btn = $("mobile-menu-btn");
    const drawer = $("mobile-drawer");
    if (!btn || !drawer) return;

    btn.addEventListener("click", () => {
      const open = drawer.classList.toggle("is-open");
      btn.setAttribute("aria-expanded", String(open));
    });

    drawer.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        drawer.classList.remove("is-open");
        btn.setAttribute("aria-expanded", "false");
      });
    });
  }

  /* ------------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------------ */
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initMobileMenu();
    initCategoryTabs();

    visualizer = new window.ProtocolVisualizer($("topology-svg"));
    initPlaybackControls();

    // Support URL parameter ?proto=tls13 etc.
    const params = new URLSearchParams(window.location.search);
    const initialProto = params.get("proto");
    selectProtocol(
      PROTOCOLS.some((p) => p.id === initialProto) ? initialProto : PROTOCOLS[0].id,
      true
    );

    renderOsiExplorer();
    renderProtocolMatrix();
    renderQuiz();

    if (typeof window.initProtocolVisitorCounter === "function") {
      window.initProtocolVisitorCounter();
    }
  });
})();
