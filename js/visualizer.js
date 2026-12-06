/* ==========================================================================
   通信・ネットワークプロトコル視覚化図鑑（Network Protocol Atlas）
   SVG トポロジ描画＆ステップ実行パケットアニメーションエンジン
   ========================================================================== */
(function (global) {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const NODE_W = 136;
  const NODE_H = 64;

  const STYLE_PALETTE = {
    plain: { fill: "#d97706", stroke: "#fef3c7", text: "#ffffff", icon: "🔓" },
    encrypt: { fill: "#059669", stroke: "#d1fae5", text: "#ffffff", icon: "🔒" },
    route: { fill: "#0284c7", stroke: "#e0f2fe", text: "#ffffff", icon: "➜" },
    auth: { fill: "#ea580c", stroke: "#ffedd5", text: "#ffffff", icon: "🔑" }
  };

  function el(tag, attrs, parent) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (parent) parent.appendChild(node);
    return node;
  }

  function getIconPath(type) {
    switch (type) {
      case "laptop":
        return "M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v8H4V6zm-2 10h20v1.5a1.5 1.5 0 0 1-1.5 1.5h-17A1.5 1.5 0 0 1 2 17.5V16z";
      case "router":
        return "M3 14h18v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5zm4-7l5-4 5 4h-3v4h-4V7H7zm0 10h2v1H7v-1zm4 0h2v1h-2v-1zm4 0h2v1h-2v-1z";
      case "shield":
        return "M12 2L4 5v6c0 5.25 3.4 10.15 8 11.5 4.6-1.35 8-6.25 8-11.5V5l-8-3zm-1 13l-3-3 1.4-1.4L11 12.2l4.6-4.6L17 9l-6 6z";
      case "key":
        return "M14.5 4a5.5 5.5 0 0 0-5.17 7.36L3 17.69V21h3.31l1.69-1.69v-2h2v-2h1.64A5.5 5.5 0 1 0 14.5 4zm1.5 5a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3z";
      case "dns":
        return "M4 4h16v5H4V4zm0 6h16v5H4v-5zm0 6h16v4H4v-4zm3-9.5a1 1 0 1 0 0-2 1 1 0 0 0 0 2zm0 6a1 1 0 1 0 0-2 1 1 0 0 0 0 2z";
      case "globe":
        return "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm7.9 9h-3.1a15.3 15.3 0 0 0-1.2-5.1A8 8 0 0 1 19.9 11zM12 4.1c1 1.4 1.8 3.9 2 6.9h-4c.2-3 1-5.5 2-6.9zM4.1 13h3.1c.2 1.9.6 3.7 1.2 5.1A8 8 0 0 1 4.1 13zm3.1-2H4.1a8 8 0 0 1 4.3-5.1A15.3 15.3 0 0 0 7.2 11zm4.8 8.9c-1-1.4-1.8-3.9-2-6.9h4c-.2 3-1 5.5-2 6.9zm3.6-1.8c.6-1.4 1-3.2 1.2-5.1h3.1a8 8 0 0 1-4.3 5.1z";
      case "server":
      default:
        return "M4 3h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zm0 10h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1zm3-7a1 1 0 1 0 0 2 1 1 0 0 0 0-2zm0 10a1 1 0 1 0 0 2 1 1 0 0 0 0-2z";
    }
  }

  function easeInOutCubic(t) {
    return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  }

  function quadPoint(p0, pc, p1, t) {
    const mt = 1 - t;
    return {
      x: mt * mt * p0.x + 2 * mt * t * pc.x + t * t * p1.x,
      y: mt * mt * p0.y + 2 * mt * t * pc.y + t * t * p1.y
    };
  }

  class ProtocolVisualizer {
    constructor(svgElement) {
      this.svg = svgElement;
      this.protocol = null;
      this.nodeMap = new Map();
      this.rafId = null;
      this.speed = 1;
      this.layerLinks = null;
      this.layerTunnels = null;
      this.layerNodes = null;
      this.layerStates = null;
      this.layerPackets = null;
    }

    setSpeed(multiplier) {
      this.speed = Number(multiplier) || 1;
    }

    stopAnimation() {
      if (this.rafId) {
        cancelAnimationFrame(this.rafId);
        this.rafId = null;
      }
    }

    loadProtocol(protocol) {
      this.stopAnimation();
      this.protocol = protocol;
      this.nodeMap.clear();
      this.svg.innerHTML = "";
      this.svg.setAttribute("viewBox", "0 0 920 340");

      const defs = el("defs", {}, this.svg);
      const marker = el(
        "marker",
        {
          id: "npa-arrow",
          viewBox: "0 0 10 10",
          refX: "8",
          refY: "5",
          markerWidth: "6",
          markerHeight: "6",
          orient: "auto-start-reverse"
        },
        defs
      );
      el("path", { d: "M 0 1.5 L 10 5 L 0 8.5 z", fill: "var(--border-strong)" }, marker);

      // Layers in crisp painting order
      this.layerLinks = el("g", { class: "layer-links" }, this.svg);
      this.layerTunnels = el("g", { class: "layer-tunnels" }, this.svg);
      this.layerNodes = el("g", { class: "layer-nodes" }, this.svg);
      this.layerStates = el("g", { class: "layer-states" }, this.svg);
      this.layerPackets = el("g", { class: "layer-packets" }, this.svg);

      protocol.nodes.forEach((n) => this.nodeMap.set(n.id, n));
      this.renderBaseLinks();
      this.renderNodes();
    }

    renderBaseLinks(downLinks = []) {
      this.layerLinks.innerHTML = "";
      const isDown = (a, b) =>
        downLinks.some(
          (d) => (d.from === a && d.to === b) || (d.from === b && d.to === a)
        );

      this.protocol.links.forEach((lnk) => {
        const from = this.nodeMap.get(lnk.from);
        const to = this.nodeMap.get(lnk.to);
        if (!from || !to) return;

        const down = isDown(lnk.from, lnk.to);
        const cls = ["svg-link-base"];
        if (lnk.dashed) cls.push("is-dashed");
        if (down) cls.push("is-down");

        el(
          "line",
          {
            x1: from.x,
            y1: from.y,
            x2: to.x,
            y2: to.y,
            class: cls.join(" ")
          },
          this.layerLinks
        );

        const mx = (from.x + to.x) / 2;
        const my = (from.y + to.y) / 2;
        const dy = Math.abs(from.y - to.y) < 12 ? -10 : -7;

        if (down) {
          const g = el("g", { transform: `translate(${mx}, ${my})` }, this.layerLinks);
          el("rect", { x: -42, y: -11, width: 84, height: 20, rx: 5, fill: "#be123c" }, g);
          const t = el(
            "text",
            {
              x: 0,
              y: 3,
              "text-anchor": "middle",
              fill: "#ffffff",
              "font-family": "var(--font-mono)",
              "font-size": "9.5",
              "font-weight": "700"
            },
            g
          );
          t.textContent = "× LINK DOWN";
        } else if (lnk.label) {
          const text = el(
            "text",
            {
              x: mx,
              y: my + dy,
              "text-anchor": "middle",
              class: "svg-link-label"
            },
            this.layerLinks
          );
          text.textContent = lnk.label;
        }
      });
    }

    renderTunnels(tunnels = []) {
      this.layerTunnels.innerHTML = "";
      tunnels.forEach((tun) => {
        const from = this.nodeMap.get(tun.from);
        const to = this.nodeMap.get(tun.to);
        if (!from || !to) return;

        el(
          "line",
          {
            x1: from.x,
            y1: from.y,
            x2: to.x,
            y2: to.y,
            class: "svg-tunnel-halo"
          },
          this.layerTunnels
        );
        el(
          "line",
          {
            x1: from.x,
            y1: from.y,
            x2: to.x,
            y2: to.y,
            class: "svg-tunnel-core"
          },
          this.layerTunnels
        );

        if (tun.label) {
          const mx = (from.x + to.x) / 2;
          const my = (from.y + to.y) / 2 + 22;
          const pillW = Math.min(270, Math.max(118, tun.label.length * 7.2 + 26));
          const g = el("g", { transform: `translate(${mx}, ${my})` }, this.layerTunnels);
          el(
            "rect",
            {
              x: -pillW / 2,
              y: -11,
              width: pillW,
              height: 21,
              rx: 10,
              fill: "var(--accent-encrypt-bg)",
              stroke: "var(--accent-encrypt-bright)",
              "stroke-width": "1.2"
            },
            g
          );
          const txt = el(
            "text",
            {
              x: 0,
              y: 3,
              "text-anchor": "middle",
              fill: "var(--accent-encrypt-ink)",
              "font-family": "var(--font-mono)",
              "font-size": "9.8",
              "font-weight": "700"
            },
            g
          );
          txt.textContent = `🔒 ${tun.label}`;
        }
      });
    }

    renderNodes() {
      this.layerNodes.innerHTML = "";
      this.protocol.nodes.forEach((n) => {
        const g = el(
          "g",
          {
            class: "svg-node-group",
            "data-node-id": n.id,
            transform: `translate(${n.x}, ${n.y})`
          },
          this.layerNodes
        );

        // Node card box
        el(
          "rect",
          {
            x: -NODE_W / 2,
            y: -NODE_H / 2,
            width: NODE_W,
            height: NODE_H,
            rx: 10,
            class: "svg-node-box"
          },
          g
        );

        // Left icon chip
        el(
          "rect",
          {
            x: -NODE_W / 2 + 8,
            y: -15,
            width: 30,
            height: 30,
            rx: 7,
            fill: "var(--bg-subtle)"
          },
          g
        );

        const iconG = el(
          "g",
          { transform: `translate(${-NODE_W / 2 + 13}, -10) scale(0.83)` },
          g
        );
        el(
          "path",
          {
            d: getIconPath(n.icon),
            fill: "var(--ink-secondary)"
          },
          iconG
        );

        // Title lines
        const titleLines = n.title.split("\n");
        titleLines.forEach((line, i) => {
          const t = el(
            "text",
            {
              x: -NODE_W / 2 + 45,
              y: titleLines.length > 1 ? -10 + i * 13 : -6,
              class: "svg-node-title"
            },
            g
          );
          t.textContent = line;
        });

        // IP / subtitle lines
        const ipLines = (n.ip || "").split("\n");
        ipLines.forEach((line, i) => {
          const t = el(
            "text",
            {
              x: -NODE_W / 2 + 45,
              y: (titleLines.length > 1 ? 16 : 10) + i * 11.5,
              class: "svg-node-ip"
            },
            g
          );
          t.textContent = line;
        });
      });
    }

    updateNodeStates(step) {
      const activeSet = new Set(step.activeNodes || []);
      const modeClass =
        step.mode === "encrypt"
          ? "is-encrypt"
          : step.mode === "auth"
          ? "is-auth"
          : "is-active";

      this.layerNodes.querySelectorAll(".svg-node-group").forEach((g) => {
        const id = g.getAttribute("data-node-id");
        g.classList.remove("is-active", "is-encrypt", "is-auth");
        if (activeSet.has(id)) {
          g.classList.add(modeClass);
        }
      });

      this.layerStates.innerHTML = "";
      const states = step.nodeStates || {};
      Object.entries(states).forEach(([nodeId, info]) => {
        const n = this.nodeMap.get(nodeId);
        if (!n || !info || !info.text) return;

        const yOffset = n.y > 240 ? -NODE_H / 2 - 17 : NODE_H / 2 + 16;
        const textLen = info.text.length;
        const w = Math.min(182, Math.max(92, textLen * 8.4 + 18));
        const g = el(
          "g",
          { transform: `translate(${n.x}, ${n.y + yOffset})` },
          this.layerStates
        );

        const toneCls = info.tone ? `is-${info.tone}` : "";
        el(
          "rect",
          {
            x: -w / 2,
            y: -10,
            width: w,
            height: 20,
            rx: 6,
            class: `svg-state-bg ${toneCls}`
          },
          g
        );

        const t = el(
          "text",
          {
            x: 0,
            y: 3.5,
            "text-anchor": "middle",
            class: "svg-state-text"
          },
          g
        );
        t.textContent = info.text;
      });
    }

    renderStep(step, onComplete) {
      this.stopAnimation();
      this.renderBaseLinks(step.downLinks || []);
      this.renderTunnels(step.tunnels || []);
      this.updateNodeStates(step);
      this.animatePackets(step.packets || [], onComplete);
    }

    animatePackets(packets, onComplete) {
      this.layerPackets.innerHTML = "";
      if (!packets.length) {
        if (onComplete) onComplete();
        return;
      }

      const reduceMotion =
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;

      const baseDuration = 1050 / this.speed;
      const items = packets
        .map((pkt) => {
          const from = this.nodeMap.get(pkt.from);
          const to = this.nodeMap.get(pkt.to);
          if (!from || !to) return null;

          const pal = STYLE_PALETTE[pkt.style] || STYLE_PALETTE.route;
          const g = el("g", { opacity: "0" }, this.layerPackets);

          const labelStr = pkt.label || "Packet";
          const pillW = Math.min(235, Math.max(88, labelStr.length * 6.8 + 26));
          const pillH = 24;

          // Subtle drop halo
          el(
            "rect",
            {
              x: -pillW / 2 - 2,
              y: -pillH / 2 - 2,
              width: pillW + 4,
              height: pillH + 4,
              rx: 13,
              fill: pal.fill,
              opacity: "0.18"
            },
            g
          );

          // Main packet capsule
          el(
            "rect",
            {
              x: -pillW / 2,
              y: -pillH / 2,
              width: pillW,
              height: pillH,
              rx: 12,
              fill: pal.fill,
              stroke: pal.stroke,
              "stroke-width": "1.6"
            },
            g
          );

          const txt = el(
            "text",
            {
              x: 0,
              y: 3.8,
              "text-anchor": "middle",
              fill: pal.text,
              "font-family": "var(--font-mono)",
              "font-size": "10.3",
              "font-weight": "700"
            },
            g
          );
          txt.textContent = labelStr;

          const isSelf = pkt.from === pkt.to;
          const curveOffset = pkt.curveOffset || 0;
          const mx = (from.x + to.x) / 2;
          const my = (from.y + to.y) / 2 + curveOffset;

          return {
            pkt,
            from,
            to,
            mid: { x: mx, y: my },
            g,
            isSelf,
            delayMs: (pkt.delay || 0) * baseDuration,
            durationMs: baseDuration
          };
        })
        .filter(Boolean);

      if (reduceMotion) {
        items.forEach((it) => {
          const pos = it.isSelf
            ? { x: it.from.x, y: it.from.y - 44 }
            : quadPoint(it.from, it.mid, it.to, it.pkt.lost ? 0.52 : 0.72);
          it.g.setAttribute("transform", `translate(${pos.x}, ${pos.y})`);
          it.g.setAttribute("opacity", it.pkt.lost ? "0.75" : "1");
        });
        if (onComplete) onComplete();
        return;
      }

      const startTime = performance.now();
      const maxEnd = Math.max(...items.map((it) => it.delayMs + it.durationMs));

      const frame = (now) => {
        const elapsed = now - startTime;

        items.forEach((it) => {
          const localT = (elapsed - it.delayMs) / it.durationMs;
          if (localT < 0) {
            it.g.setAttribute("opacity", "0");
            return;
          }

          const clamped = Math.min(1, localT);
          const eased = easeInOutCubic(clamped);

          if (it.isSelf) {
            // Internal node processing orbit above the router/node
            const angle = -Math.PI + eased * Math.PI * 2;
            const px = it.from.x + Math.cos(angle) * 26;
            const py = it.from.y - 46 + Math.sin(angle) * 7;
            it.g.setAttribute("transform", `translate(${px.toFixed(1)}, ${py.toFixed(1)})`);
            it.g.setAttribute("opacity", "1");
          } else if (it.pkt.lost) {
            // Packet travels halfway and drops cleanly
            const stopAt = 0.56;
            const progress = Math.min(stopAt, eased * stopAt);
            const pos = quadPoint(it.from, it.mid, it.to, progress);
            const dropY = clamped > 0.7 ? (clamped - 0.7) * 32 : 0;
            const alpha = clamped > 0.75 ? Math.max(0.45, 1 - (clamped - 0.75) * 1.8) : 1;
            it.g.setAttribute("transform", `translate(${pos.x.toFixed(1)}, ${(pos.y + dropY).toFixed(1)})`);
            it.g.setAttribute("opacity", alpha.toFixed(2));
          } else {
            // Smooth travel from 12% to 84% of link so packet settles legibly near target
            const pathT = 0.1 + eased * 0.74;
            const pos = quadPoint(it.from, it.mid, it.to, pathT);
            const alpha = clamped < 0.08 ? clamped / 0.08 : 1;
            it.g.setAttribute("transform", `translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})`);
            it.g.setAttribute("opacity", alpha.toFixed(2));
          }
        });

        if (elapsed < maxEnd) {
          this.rafId = requestAnimationFrame(frame);
        } else {
          this.rafId = null;
          if (onComplete) onComplete();
        }
      };

      this.rafId = requestAnimationFrame(frame);
    }
  }

  global.ProtocolVisualizer = ProtocolVisualizer;
})(window);
