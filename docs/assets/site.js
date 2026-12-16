/* Patch Raccoon — Interactive Multi-Plane Parallax, Scrollytelling & Triage Workbench
 * Zero external dependencies · Compositor-only transforms · Reduced-motion compliant
 */
(function () {
  "use strict";

  const root = document.documentElement;
  const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  let motionEnabled = !prefersReduced.matches;

  const motionBtn = document.getElementById("toggle-parallax-motion");
  const motionLabel = document.getElementById("motion-btn-label");

  function syncMotionState() {
    root.setAttribute("data-motion", motionEnabled ? "active" : "reduced");
    if (motionLabel) {
      motionLabel.textContent = motionEnabled ? "Parallax: On" : "Parallax: Paused";
    }
    if (motionBtn) {
      motionBtn.setAttribute("aria-label", motionEnabled ? "Pause parallax and spatial motion" : "Enable parallax and spatial motion");
    }
  }

  prefersReduced.addEventListener("change", function (e) {
    motionEnabled = !e.matches;
    syncMotionState();
    resetPointerTransforms();
    updateScrollFallback();
  });

  if (motionBtn) {
    motionBtn.addEventListener("click", function () {
      motionEnabled = !motionEnabled;
      syncMotionState();
      resetPointerTransforms();
      updateScrollFallback();
    });
  }
  syncMotionState();

  /* ========================================================================
     1. Scroll Progress Fallback + Multi-Plane Hero Depth & Subtle Optical Tilt
     ======================================================================== */
  const supportsScrollTimeline =
    typeof CSS !== "undefined" &&
    CSS.supports &&
    CSS.supports("(animation-timeline: scroll()) and (animation-range: 0% 100%)");

  const supportsViewTimeline =
    typeof CSS !== "undefined" &&
    CSS.supports &&
    CSS.supports("(animation-timeline: view()) and (animation-range: entry)");

  const heroAssembly = document.getElementById("hero-optical-assembly");
  const heroBackplane = document.getElementById("hero-backplane");
  const heroFrame = document.getElementById("hero-optical-frame");
  const heroPlate = document.getElementById("hero-plate-img");

  function clamp(val, min, max) {
    return Math.max(min, Math.min(max, val));
  }

  function updateScrollFallback() {
    const maxScroll = Math.max(1, root.scrollHeight - window.innerHeight);
    const ratio = clamp(window.scrollY / maxScroll, 0, 1);
    if (!supportsScrollTimeline || !motionEnabled) {
      root.style.setProperty("--scroll-ratio", ratio.toFixed(4));
    }

    if (!motionEnabled) {
      if (heroBackplane) heroBackplane.style.transform = "none";
      if (heroPlate) heroPlate.style.transform = "none";
      return;
    }

    if (!supportsViewTimeline && heroAssembly) {
      const rect = heroAssembly.getBoundingClientRect();
      const progress = clamp((window.innerHeight * 0.5 - (rect.top + rect.height * 0.5)) / window.innerHeight, -1, 1);
      if (heroBackplane) {
        heroBackplane.style.transform = "translate3d(0, " + (progress * -22).toFixed(1) + "px, 0)";
      }
      if (heroPlate) {
        heroPlate.style.transform = "scale(1.04) translate3d(0, " + (progress * 15).toFixed(1) + "px, 0)";
      }
    }
  }

  let scrollTicking = false;
  window.addEventListener("scroll", function () {
    if (!scrollTicking) {
      window.requestAnimationFrame(function () {
        updateScrollFallback();
        scrollTicking = false;
      });
      scrollTicking = true;
    }
  }, { passive: true });
  window.addEventListener("resize", updateScrollFallback);
  updateScrollFallback();

  /* Restrained optical spotlight & micro-perspective on optical frames (<= 2.2 deg) */
  const interactiveFrames = Array.from(document.querySelectorAll("[data-optical-frame]"));

  function resetPointerTransforms() {
    interactiveFrames.forEach(function (frame) {
      frame.style.transform = "none";
      frame.style.setProperty("--spot-x", "52%");
      frame.style.setProperty("--spot-y", "46%");
    });
  }

  interactiveFrames.forEach(function (frame) {
    frame.addEventListener("pointermove", function (ev) {
      if (!motionEnabled || window.innerWidth < 900) return;
      const rect = frame.getBoundingClientRect();
      const nx = clamp((ev.clientX - rect.left) / rect.width, 0, 1);
      const ny = clamp((ev.clientY - rect.top) / rect.height, 0, 1);
      const rotY = ((nx - 0.5) * 3.6).toFixed(2);
      const rotX = ((0.5 - ny) * 2.8).toFixed(2);
      frame.style.setProperty("--spot-x", (nx * 100).toFixed(1) + "%");
      frame.style.setProperty("--spot-y", (ny * 100).toFixed(1) + "%");
      frame.style.transform = "rotateX(" + rotX + "deg) rotateY(" + rotY + "deg)";
    });

    frame.addEventListener("pointerleave", function () {
      frame.style.transform = "none";
    });
  });

  /* ========================================================================
     2. Primary Section Active Nav Tracking
     ======================================================================== */
  const navLinks = Array.from(document.querySelectorAll(".nav-link[href^='#']"));
  const trackedMainSections = navLinks
    .map(function (a) { return document.querySelector(a.getAttribute("href")); })
    .filter(Boolean);

  if ("IntersectionObserver" in window && trackedMainSections.length) {
    const navObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          const activeHash = "#" + entry.target.id;
          navLinks.forEach(function (link) {
            link.classList.toggle("is-active", link.getAttribute("href") === activeHash);
          });
        }
      });
    }, { rootMargin: "-24% 0px -60% 0px" });

    trackedMainSections.forEach(function (sec) { navObserver.observe(sec); });
  }

  /* ========================================================================
     3. Pinned 4-Plate Scrollytelling Theater
     ======================================================================== */
  const PLATE_META = [
    {
      badge: "PLATE 01 / 04 · AIR-GAPPED TRIAGE ENGINE",
      ref: "examples/inspector.json · examples/portable.json",
      title: "Plate 01 — Air-Gapped Evidence Filter Planes",
      src: "assets/triage-hero-layers.webp",
      caption: "27 active findings enter; 19 dormant CRITICAL archive findings drop below live exposures while 2 verified P0 cards emerge.",
      k1: ["Raw Top-20 Noise", "19 archive CRITICAL"],
      k2: ["Hidden Outside Top-20", "#24 no-patch-lib"],
      k3: ["Verified P0 Output", "2 web-prod cards"]
    },
    {
      badge: "PLATE 02 / 04 · RUNTIME & OCI DIGEST PROOF",
      ref: "examples/workloads.json · digest-map.json",
      title: "Plate 02 — Exact OCI Platform Digest Join",
      src: "assets/runtime-digest-plane.webp",
      caption: "Manifest conduits illuminate web@sha256:aaaa… on running ECS/K8s tasks; mutable tags and unverified archive digests stay dark.",
      k1: ["Identity Join", "Immutable sha256"],
      k2: ["Multi-Arch OCI", "Index vs. child"],
      k3: ["Missing Match", "Unknown ≠ retired"]
    },
    {
      badge: "PLATE 03 / 04 · LAYER LINEAGE & PACKAGE GRAPH",
      ref: "docs/installed-dependencies.md",
      title: "Plate 03 — Dependency Graph & Base Layer Strata",
      src: "assets/lineage-dependency-strata.webp",
      caption: "Upper directed graph traces lantern-shell → lantern-codec → lantern-parser while lower DiffID strata map inherited OS layers.",
      k1: ["App Introducer", "lantern-shell@2.1.0"],
      k2: ["SLSA Base Prefix", "REBUILD_BASE"],
      k3: ["Ambiguous Layer", "Held per-image"]
    },
    {
      badge: "PLATE 04 / 04 · 0600 VAULT & FAIL-CLOSED GATE",
      ref: "docs/ticket-planning.md · SECURITY.md",
      title: "Plate 04 — Owner-Only Ledger & Urgent Delivery Gate",
      src: "assets/gated-owner-handoff.webp",
      caption: "0600 SQLite vault dispatches scoped owner dossiers while held P0/P1 routes halt grouped delivery planning (exit 2).",
      k1: ["Local Permissions", "0600 · FD-verified"],
      k2: ["Held Urgent Route", "Aborts plan (exit 2)"],
      k3: ["Ticket Transport", "2xx-only · no proxy"]
    }
  ];

  const scrollySteps = Array.from(document.querySelectorAll(".scrolly-step[data-plate-index]"));
  const stageSlides = Array.from(document.querySelectorAll(".stage-slide[data-slide-index]"));
  const plateDots = Array.from(document.querySelectorAll(".plate-dot-btn[data-goto-plate]"));
  const stageCoordText = document.getElementById("sticky-plate-coord");
  const stageAnnotation = document.getElementById("sticky-plate-annotation");
  const stageExpandBtn = document.getElementById("sticky-expand-btn");
  const stK1Lbl = document.getElementById("st-k1-lbl");
  const stK1Val = document.getElementById("st-k1-val");
  const stK2Lbl = document.getElementById("st-k2-lbl");
  const stK2Val = document.getElementById("st-k2-val");
  const stK3Lbl = document.getElementById("st-k3-lbl");
  const stK3Val = document.getElementById("st-k3-val");

  let activePlateIdx = 0;

  function setActivePlate(idx) {
    const meta = PLATE_META[idx];
    if (!meta) return;
    activePlateIdx = idx;

    scrollySteps.forEach(function (step, i) {
      step.classList.toggle("is-current", i === idx);
    });
    stageSlides.forEach(function (slide, i) {
      slide.classList.toggle("is-active", i === idx);
    });
    plateDots.forEach(function (btn, i) {
      btn.setAttribute("aria-current", i === idx ? "true" : "false");
    });

    if (stageCoordText) stageCoordText.textContent = meta.badge;
    if (stageAnnotation) {
      stageAnnotation.innerHTML = "";
      const strong = document.createElement("strong");
      strong.textContent = "[" + meta.ref + "]";
      stageAnnotation.appendChild(strong);
      stageAnnotation.appendChild(document.createTextNode(" " + meta.caption));
    }
    if (stageExpandBtn) {
      stageExpandBtn.setAttribute("data-lightbox-src", meta.src);
      stageExpandBtn.setAttribute("data-lightbox-title", meta.title);
      stageExpandBtn.setAttribute("data-lightbox-caption", meta.caption);
    }
    if (stK1Lbl) stK1Lbl.textContent = meta.k1[0];
    if (stK1Val) stK1Val.textContent = meta.k1[1];
    if (stK2Lbl) stK2Lbl.textContent = meta.k2[0];
    if (stK2Val) stK2Val.textContent = meta.k2[1];
    if (stK3Lbl) stK3Lbl.textContent = meta.k3[0];
    if (stK3Val) stK3Val.textContent = meta.k3[1];
  }

  if ("IntersectionObserver" in window && scrollySteps.length) {
    const visibleSteps = new Set();
    let scrollyInitialized = false;
    const stepObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          visibleSteps.add(entry.target);
        } else {
          visibleSteps.delete(entry.target);
        }
      });
      if (!scrollyInitialized && window.scrollY < 80) {
        scrollyInitialized = true;
        setActivePlate(0);
        return;
      }
      scrollyInitialized = true;
      if (visibleSteps.size > 0) {
        const focalY = window.innerHeight * 0.36;
        let bestStep = null;
        let bestDist = Infinity;
        visibleSteps.forEach(function (el) {
          const r = el.getBoundingClientRect();
          const center = r.top + r.height * 0.4;
          const dist = Math.abs(center - focalY);
          if (dist < bestDist) {
            bestDist = dist;
            bestStep = el;
          }
        });
        if (bestStep) {
          const idx = parseInt(bestStep.getAttribute("data-plate-index") || "0", 10);
          if (idx !== activePlateIdx) setActivePlate(idx);
        }
      }
    }, { rootMargin: "-22% 0px -42% 0px", threshold: [0, 0.25, 0.5, 0.75] });

    scrollySteps.forEach(function (step) { stepObserver.observe(step); });
  }

  plateDots.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const idx = parseInt(btn.getAttribute("data-goto-plate") || "0", 10);
      setActivePlate(idx);
      const targetStep = scrollySteps[idx];
      if (targetStep) {
        targetStep.scrollIntoView({ behavior: motionEnabled ? "smooth" : "auto", block: "center" });
      }
    });
  });

  document.querySelectorAll("[data-focus-plate]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const idx = parseInt(btn.getAttribute("data-focus-plate") || "0", 10);
      setActivePlate(idx);
    });
  });

  /* ========================================================================
     4. Native <dialog> Full-Resolution Plate Lightbox
     ======================================================================== */
  const plateDialog = document.getElementById("plate-lightbox");
  const dialogImg = document.getElementById("lightbox-img");
  const dialogTitle = document.getElementById("lightbox-title");
  const dialogCaption = document.getElementById("lightbox-caption");
  const dialogClose = document.getElementById("lightbox-close");

  document.querySelectorAll("[data-lightbox-src]").forEach(function (trigger) {
    trigger.addEventListener("click", function () {
      if (!plateDialog || typeof plateDialog.showModal !== "function") return;
      const src = trigger.getAttribute("data-lightbox-src") || "";
      const title = trigger.getAttribute("data-lightbox-title") || "Technical Plate";
      const cap = trigger.getAttribute("data-lightbox-caption") || "";
      if (dialogImg) {
        dialogImg.src = src;
        dialogImg.alt = cap || title;
      }
      if (dialogTitle) dialogTitle.textContent = title;
      if (dialogCaption) dialogCaption.textContent = cap;
      plateDialog.showModal();
    });
  });

  if (dialogClose && plateDialog) {
    dialogClose.addEventListener("click", function () {
      plateDialog.close();
    });
    plateDialog.addEventListener("click", function (ev) {
      if (ev.target === plateDialog) plateDialog.close();
    });
  }

  /* ========================================================================
     5. Accessible Tablists (Selection Follows Focus + hidden="until-found")
     ======================================================================== */
  function initTabGroup(tablistEl) {
    if (!tablistEl) return;
    const tabs = Array.from(tablistEl.querySelectorAll("[role='tab']"));
    const panels = tabs.map(function (t) {
      return document.getElementById(t.getAttribute("data-panel-target") || "");
    });

    function selectTab(nextTab, moveFocus) {
      tabs.forEach(function (tab, i) {
        const active = tab === nextTab;
        tab.setAttribute("aria-selected", active ? "true" : "false");
        tab.setAttribute("tabindex", active ? "0" : "-1");
        const panel = panels[i];
        if (panel) {
          if (active) {
            panel.removeAttribute("hidden");
            panel.setAttribute("tabindex", "0");
          } else {
            panel.setAttribute("hidden", "until-found");
            panel.removeAttribute("tabindex");
          }
        }
      });
      if (moveFocus) {
        nextTab.focus();
      }
      if (typeof nextTab.scrollIntoView === "function") {
        try {
          nextTab.scrollIntoView({ block: "nearest", inline: "nearest", container: "nearest" });
        } catch (_e) {
          /* Fallback for older browsers without container option */
        }
      }
    }

    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () {
        selectTab(tab, false);
      });
      tab.addEventListener("keydown", function (ev) {
        let nextIdx = -1;
        if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = tabs.length - 1;
        if (nextIdx !== -1) {
          ev.preventDefault();
          selectTab(tabs[nextIdx], true);
        }
      });
      const panel = panels[idx];
      if (panel) {
        panel.addEventListener("beforematch", function () {
          selectTab(tab, false);
        });
      }
    });
  }

  document.querySelectorAll("[role='tablist']").forEach(initTabGroup);

  /* ========================================================================
     6. Interactive Triage Workbench — Persistent Node Reorder + Live Outputs
     ======================================================================== */
  const elWorkloads = document.getElementById("toggle-workloads");
  const elThreats = document.getElementById("toggle-threats");
  const elRouting = document.getElementById("toggle-routing");
  const elActiveCount = document.getElementById("sim-active-count");
  const elP0 = document.getElementById("metric-p0");
  const elP1 = document.getElementById("metric-p1");
  const elOutside = document.getElementById("metric-outside");
  const elGrouped = document.getElementById("metric-grouped");
  const queueContainer = document.getElementById("sim-queue-cards");
  const reorderStatus = document.getElementById("reorder-status");
  const elBriefPre = document.getElementById("sim-brief-output");
  const elHandoffPre = document.getElementById("sim-handoff-output");
  const elMetricsPre = document.getElementById("sim-metrics-output");
  const elCmdCode = document.getElementById("sim-cmd-code");
  const elCopySim = document.getElementById("copy-sim-cmd");
  const presetBtns = Array.from(document.querySelectorAll(".preset-btn[data-preset]"));

  function moveChildrenInOrder(container, orderedNodes) {
    const canMoveBefore = typeof Element !== "undefined" && Object.prototype.hasOwnProperty.call(Element.prototype, "moveBefore");
    orderedNodes.forEach(function (node) {
      if (canMoveBefore) {
        container.moveBefore(node, null);
      } else {
        container.appendChild(node);
      }
    });
  }

  function computeWorkbenchState(hasW, hasT, hasR) {
    if (!hasW && !hasT) {
      return {
        preset: "raw",
        p0: 0,
        p1: 0,
        outside: 0,
        grouped: 29,
        announcement: "Re-ranked with raw scanner snapshots only: 0 P0 actions, 19 Critical archive findings lead the severity list.",
        order: ["card-archive", "card-host", "card-web-patch", "card-checkout", "card-workers", "card-web-mitigate"],
        cards: {
          "card-archive": {
            rank: "#1–#19",
            tier: "Review · P2",
            pill: "pill-p2",
            cls: "",
            delta: "Baseline Top-19",
            deltaCls: "delta-hold",
            why: "Without workload inventory or KEV/EPSS feeds, 19 CRITICAL 9.9 findings on archive@sha256:bbbb… dominate the top of a severity sort while actual deployment status is unknown."
          },
          "card-host": {
            rank: "#20–#21",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "",
            delta: "Ungrouped (2 hosts)",
            deltaCls: "delta-hold",
            why: "api-host-a and api-host-b stay 2 separate actions because shared change_target linux-prod/baseline requires --workloads."
          },
          "card-web-patch": {
            rank: "#22",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "",
            delta: "Buried (#22)",
            deltaCls: "delta-hold",
            why: "HIGH 7.8 CVE-2099-9000020 on web@sha256:aaaa… sits behind 19 dormant archive Criticals when runtime and KEV evidence are absent."
          },
          "card-checkout": {
            rank: "#23",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "",
            delta: "Buried (#23)",
            deltaCls: "delta-hold",
            why: "Portable image finding on ghcr.io/example/checkout@sha256:dddd… lacks owner and KEV context."
          },
          "card-workers": {
            rank: "#25–#26",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "",
            delta: "2 separate actions",
            deltaCls: "delta-hold",
            why: "sample-parser on batch and events workers cannot group into one shared manifest patch without workers/shared-build inventory target."
          },
          "card-web-mitigate": {
            rank: "#24",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "",
            delta: "Missed outside Top-20",
            deltaCls: "delta-hold",
            why: "MEDIUM 5.1 CVE-2099-9000023 with fixAvailable=NO ranks #24 by raw severity—invisible to a 20-item triage budget."
          }
        }
      };
    }

    if (hasW && !hasT) {
      return {
        preset: "workloads",
        p0: 0,
        p1: 1,
        outside: 1,
        grouped: 28,
        announcement: "Re-ranked with runtime workload inventory: live services rise ahead of 19 dormant archive findings; shared host & worker targets group 29 changes into 28.",
        order: ["card-host", "card-web-patch", "card-web-mitigate", "card-checkout", "card-workers", "card-archive"],
        cards: {
          "card-host": {
            rank: "Queue #1",
            tier: "Next · P1",
            pill: "pill-p1",
            cls: "is-p1",
            delta: "▲ Grouped 2 → 1 host change",
            deltaCls: "delta-up",
            why: "Fresh Inspector EC2 runtime process observation + shared linux-prod/baseline target groups api-host-a and api-host-b into one P1 patch action."
          },
          "card-web-patch": {
            rank: "Queue #2",
            tier: "Review · P2 (Live Public)",
            pill: "pill-p2",
            cls: "",
            delta: "▲ Above archive Criticals",
            deltaCls: "delta-down",
            why: "Exact digest match on public-facing web-prod elevates web@sha256:aaaa… ahead of all 19 unconfirmed archive Criticals."
          },
          "card-web-mitigate": {
            rank: "Queue #3",
            tier: "Review · P2 (Live Public)",
            pill: "pill-p2",
            cls: "",
            delta: "▲ #24 → #3 (Live)",
            deltaCls: "delta-down",
            why: "Confirmed public deployment pulls no-patch-lib into the top 3; attach --kev to test active exploitation urgency."
          },
          "card-checkout": {
            rank: "Queue #4",
            tier: "Review · P2 (Owner: shop)",
            pill: "pill-p2",
            cls: "",
            delta: "Bound to shop",
            deltaCls: "delta-down",
            why: "Confirmed deployment on example-checkout binds owner 'shop' and change_target checkout/container."
          },
          "card-workers": {
            rank: "Queue #7",
            tier: "Grouped Patch · P2",
            pill: "pill-p2",
            cls: "",
            delta: "⊕ Grouped 2 digests → 1",
            deltaCls: "delta-down",
            why: "Shared /app/requirements.txt across workers/shared-build merges batch & events digests into one change."
          },
          "card-archive": {
            rank: "Queue #10–#28",
            tier: "Unknown Workload · P2",
            pill: "pill-muted",
            cls: "is-demoted",
            delta: "▼ Demoted below live",
            deltaCls: "delta-down",
            why: "19 CRITICAL archive@sha256:bbbb… findings drop behind confirmed workloads without falsely claiming the image is retired."
          }
        }
      };
    }

    if (!hasW && hasT) {
      return {
        preset: "threats",
        p0: 0,
        p1: 4,
        outside: 3,
        grouped: 29,
        announcement: "Re-ranked with CISA KEV and daily EPSS only: 4 P1 actions flagged, withholding P0 until runtime deployment is proven.",
        order: ["card-web-patch", "card-checkout", "card-web-mitigate", "card-host", "card-archive", "card-workers"],
        cards: {
          "card-web-patch": {
            rank: "Queue #1",
            tier: "Next · P1 (KEV Listed)",
            pill: "pill-p1",
            cls: "is-p1",
            delta: "▲ KEV match (holds P0)",
            deltaCls: "delta-hold",
            why: "CISA KEV promotes CVE-2099-9000020 immediately to P1—refusing to wait for missing inventory while withholding P0 until live exposure is confirmed."
          },
          "card-checkout": {
            rank: "Queue #2",
            tier: "Next · P1 (KEV Listed)",
            pill: "pill-p1",
            cls: "is-p1",
            delta: "▲ KEV match",
            deltaCls: "delta-hold",
            why: "CVE-2099-9000020 on ghcr.io/example/checkout@sha256:dddd… rises to P1 pending runtime deployment confirmation."
          },
          "card-web-mitigate": {
            rank: "Queue #3",
            tier: "Next · P1 (KEV · No Fix)",
            pill: "pill-p1",
            cls: "is-p1",
            delta: "▲ #24 → #3 via KEV",
            deltaCls: "delta-up",
            why: "KEV catalog match rescues MEDIUM 5.1 CVE-2099-9000023 from rank #24 into urgent P1 mitigation review."
          },
          "card-host": {
            rank: "Queue #4",
            tier: "Next · P1 (EPSS 0.20)",
            pill: "pill-p1",
            cls: "is-p1",
            delta: "▲ EPSS ≥ 0.10 + Runtime",
            deltaCls: "delta-hold",
            why: "Fresh daily EPSS 0.20 plus EC2 process observation flags api-host-a; supply --workloads to group sibling hosts."
          },
          "card-archive": {
            rank: "Queue #5–#23",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "is-demoted",
            delta: "No KEV / Low EPSS",
            deltaCls: "delta-down",
            why: "Archive Criticals carry neither KEV listing nor high EPSS, sorting behind actively exploited advisories."
          },
          "card-workers": {
            rank: "Queue #24–#25",
            tier: "Review · P2",
            pill: "pill-muted",
            cls: "is-demoted",
            delta: "Ungrouped",
            deltaCls: "delta-hold",
            why: "Worker Python library findings remain ungrouped until --workloads supplies workers/shared-build."
          }
        }
      };
    }

    return {
      preset: hasR ? "full" : "custom",
      p0: 3,
      p1: 3,
      outside: 4,
      grouped: 28,
      announcement: "Full offline stack active: 3 Act Now P0 actions, 4 urgent findings rescued from outside raw top-20, 28 grouped changes" + (hasR ? ", with fail-closed base-lineage hold flagged." : "."),
      order: ["card-web-patch", "card-web-mitigate", "card-checkout", "card-host", "card-workers", "card-archive"],
      cards: {
        "card-web-patch": {
          rank: "Queue #1",
          tier: "Act now · P0",
          pill: "pill-p0",
          cls: "is-p0",
          delta: hasR ? "⚠ Hold: base_lineage_unverified" : "▲ #22 → #1 (P0)",
          deltaCls: hasR ? "delta-hold" : "delta-up",
          why: "CISA KEV + confirmed public deployment on web-prod promotes demo-lib (1.2.3 → 1.2.4) to P0." +
            (hasR ? " Protected ECR tag keep-prod flagged; routing marks review_required (likely_base_image, lineage unverified)." : "")
        },
        "card-web-mitigate": {
          rank: "Queue #2",
          tier: "Act now · P0 · MITIGATE",
          pill: "pill-p0",
          cls: "is-p0",
          delta: "▲ +22 ranks (was #24)",
          deltaCls: "delta-up",
          why: "MEDIUM 5.1 CVE-2099-9000023 with fixAvailable=NO promoted from raw #24 to P0 on public-facing web-prod." +
            (hasR ? " Routed to security-team (no_fix) with protected-tag KEV warning." : "")
        },
        "card-checkout": {
          rank: "Queue #3",
          tier: "Act now · P0",
          pill: "pill-p0",
          cls: "is-p0",
          delta: "▲ #23 → #3 (Owner: shop)",
          deltaCls: "delta-up",
          why: "KEV CVE-2099-9000020 confirmed running on example-checkout; ready for scoped --handoff-owner shop Markdown export."
        },
        "card-host": {
          rank: "Queue #4",
          tier: "Next · P1 (Grouped Hosts)",
          pill: "pill-p1",
          cls: "is-p1",
          delta: "⊕ 2 EC2 hosts → 1 patch",
          deltaCls: "delta-down",
          why: "EC2 runtime process observation + fresh EPSS 0.20 groups api-host-a and api-host-b under linux-prod/baseline."
        },
        "card-workers": {
          rank: "Queue #7",
          tier: "Grouped Shared Patch · P2",
          pill: "pill-p2",
          cls: "",
          delta: hasR ? "Owner: workers (resolved)" : "⊕ 2 digests → 1 manifest",
          deltaCls: "delta-down",
          why: "Shared /app/requirements.txt groups batch & events workers into one manifest update while keeping /plugins/requirements.txt separate."
        },
        "card-archive": {
          rank: "Queue #10–#28",
          tier: "Unknown Workload · P2",
          pill: "pill-muted",
          cls: "is-demoted",
          delta: "▼ −19 below urgent work",
          deltaCls: "delta-down",
          why: "19 CRITICAL archive@sha256:bbbb… findings stay tracked in closing summary (20 unknown-workload changes) without drowning out live P0s."
        }
      }
    };
  }

  function buildBriefText(state, hasW, hasT, hasR) {
    return [
      "Work to review: changes | distinct scanner findings",
      "  Observed image patches: " + (hasW ? "4 | 4" : "0 | 0"),
      "  Host patches: 2 | 3",
      "  No-fix mitigations: 2 | 1",
      "  Unknown-workload image patches: " + (hasW ? "20 | 20" : "24 | 23"),
      "Full queue: 27 distinct ranked findings / " + state.grouped + " proposed changes.",
      "Urgent findings outside raw severity top-20: " + state.outside + ".",
      hasR ? "ECR protected-tag warning: web@sha256:aaaaaaaaaaaa carries tag 'keep-prod' with 2 KEV findings." : "ECR image evidence: not supplied.",
      "",
      state.p0 > 0
        ? [
            "Act now (P0) | demo-lib (reported 1.2.3 -> 1.2.4)",
            "  Where: web-prod (us-east-1 / web@sha256:aaaaaaaaaaaa) [deployment observed · public]",
            "  Why: Listed in supplied CISA KEV catalog (CVE-2099-9000020) on public-facing workload.",
            "  Verify: Rescan replacement platform digest and confirm running digest in inventory.",
            "  Action ID: d4e0c171dc05e71acf09",
            "",
            "Act now (P0) | no-patch-lib (reported 1.2.3 · fix unavailable)",
            "  Next step: Check whether temporary protection is available (MITIGATE).",
            "  Advisory: CVE-2099-9000023 (was rank #24 in raw severity sort)",
            "  Where: web-prod (us-east-1 / web@sha256:aaaaaaaaaaaa) [deployment observed · public]",
            "  Action ID: a9f7a75d6a7f73ef1836"
          ].join("\n")
        : [
            "No P0 actions confirmed yet (P0 requires both exploitation signal and confirmed runtime exposure).",
            "Next (P1) actions queued: " + state.p1 + " | Review (P2) actions queued: " + (state.grouped - state.p1) + ".",
            "Tip: Enable both Runtime Workload Inventory and Local KEV & EPSS to verify live P0 exposure."
          ].join("\n")
    ].join("\n");
  }

  function buildHandoffOrRoutingText(hasW, hasT, hasR) {
    if (hasR) {
      return JSON.stringify({
        schema: "patch-raccoon/routing-preview/v1",
        as_of: "2026-12-09T20:00:00+00:00",
        delivery_gate: hasW && hasT ? "HOLD_EXIT_2 (1 urgent P0 action requires base-image lineage review)" : "PREVIEW_ONLY",
        items: [
          {
            id: "d4e0c171dc05e71acf09",
            priority: hasW && hasT ? "P0_NOW" : "P1_NEXT",
            fix_kind: "likely_base_image",
            status: "review_required",
            owner: hasW ? "web" : "unclassified",
            route: { destination: "github:sample-org/review", labels: ["base-image"] },
            review_reasons: ["base_lineage_unverified"]
          },
          {
            id: "a9f7a75d6a7f73ef1836",
            priority: hasW && hasT ? "P0_NOW" : "P2_VERIFY",
            fix_kind: "no_fix",
            status: "resolved",
            owner: "security-team",
            route: { destination: "jira:SEC", issue_type: "Task" }
          }
        ]
      }, null, 2);
    }

    return [
      "# Patch queue (Scoped Owner Handoff: --handoff-owner shop)",
      "",
      "| Work | Changes | Distinct scanner findings |",
      "| --- | --- | --- |",
      "| " + (hasW ? "Observed image patches" : "Unknown-workload image patches") + " | 1 | 1 |",
      "",
      "## " + (hasW && hasT ? "P0_NOW PATCH" : (hasT ? "P1_NEXT PATCH" : "P2_VERIFY PATCH")),
      "  Package: example-lib (1.2.3 -> 1.2.4)",
      "  Owner: " + (hasW ? "shop (change_target: checkout/container)" : "unknown (supply --workloads)"),
      "  Evidence: os_database (/lib/apk/db/installed)",
      "  Asset: ghcr.io/example/checkout@sha256:dddddddddddd",
      "  Advisories: CVE-2099-9000020" + (hasT ? " [CISA KEV]" : ""),
      "  Action ID: e670e1f3bae178333966",
      "  Verify: Locate package in image build, rescan replacement digest, confirm in runtime inventory."
    ].join("\n");
  }

  function renderWorkbench(animateReorder) {
    if (!elWorkloads || !elThreats || !elRouting || !queueContainer) return;
    const hasW = elWorkloads.checked;
    const hasT = elThreats.checked;
    const hasR = elRouting.checked;
    const activeCount = 1 + (hasW ? 1 : 0) + (hasT ? 1 : 0) + (hasR ? 1 : 0);
    if (elActiveCount) elActiveCount.textContent = activeCount + " / 4 planes";

    const state = computeWorkbenchState(hasW, hasT, hasR);

    presetBtns.forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-preset") === state.preset ? "true" : "false");
    });

    if (elP0) elP0.textContent = String(state.p0);
    if (elP1) elP1.textContent = String(state.p1);
    if (elOutside) elOutside.textContent = String(state.outside);
    if (elGrouped) elGrouped.textContent = String(state.grouped);

    const orderedNodes = state.order
      .map(function (id) { return document.getElementById(id); })
      .filter(Boolean);

    const applyDomUpdates = function () {
      orderedNodes.forEach(function (cardEl) {
        const cfg = state.cards[cardEl.id];
        if (!cfg) return;
        cardEl.className = "queue-card" + (cfg.cls ? " " + cfg.cls : "");
        const rankEl = cardEl.querySelector("[data-card-rank]");
        const pillEl = cardEl.querySelector("[data-card-pill]");
        const deltaEl = cardEl.querySelector("[data-card-delta]");
        const whyEl = cardEl.querySelector("[data-card-why]");
        if (rankEl) rankEl.textContent = cfg.rank;
        if (pillEl) {
          pillEl.className = "pill " + cfg.pill;
          pillEl.textContent = cfg.tier;
        }
        if (deltaEl) {
          deltaEl.className = "delta-badge " + cfg.deltaCls;
          deltaEl.textContent = cfg.delta;
        }
        if (whyEl) whyEl.textContent = cfg.why;
      });
      moveChildrenInOrder(queueContainer, orderedNodes);
    };

    if (animateReorder && motionEnabled) {
      if (typeof queueContainer.startViewTransition === "function") {
        queueContainer.startViewTransition(applyDomUpdates);
      } else if (typeof document.startViewTransition === "function") {
        document.startViewTransition(applyDomUpdates);
      } else {
        applyDomUpdates();
      }
    } else {
      applyDomUpdates();
    }

    if (animateReorder && reorderStatus) {
      reorderStatus.textContent = state.announcement;
    }

    if (elBriefPre) elBriefPre.textContent = buildBriefText(state, hasW, hasT, hasR);
    if (elHandoffPre) elHandoffPre.textContent = buildHandoffOrRoutingText(hasW, hasT, hasR);
    if (elMetricsPre) {
      elMetricsPre.textContent = JSON.stringify({
        schema: "patch-raccoon.metrics.v1",
        as_of: "2026-12-09T20:00:00+00:00",
        findings_ranked: 27,
        actions_total: state.grouped,
        actions_by_priority: {
          P0_NOW: state.p0,
          P1_NEXT: state.p1,
          P2_VERIFY: state.grouped - state.p0 - state.p1,
          P3_PLAN: 0
        },
        actions_by_type: { PATCH: state.grouped - 2, MITIGATE: 2, VERIFY_FIX: 0 },
        urgent_findings_outside_severity_top: state.outside,
        comparison_size: 20,
        evidence_without_fresh_context: hasW ? 1 : 27,
        evidence_without_owner: hasW ? 1 : 27,
        evidence_without_epss: hasT ? 0 : 27
      }, null, 2);
    }

    const cmdParts = [
      "umask 077 && mkdir -p private",
      "patch-raccoon rank \\",
      "  --findings examples/inspector.json --findings examples/portable.json \\",
      "  --as-of \"$(cat examples/as-of.txt)\" \\"
    ];
    if (hasW) cmdParts.push("  --workloads examples/workloads.json \\");
    if (hasT) cmdParts.push("  --kev examples/kev.json --epss examples/epss.csv \\");
    if (hasR) {
      cmdParts.push("  --ecr-image-evidence examples/review-demos/ecr-image-evidence.json \\");
      cmdParts.push("  --routing-policy examples/setups/routing-policy.json \\");
    }
    cmdParts.push("  --format brief --output private/sim-brief.txt");

    if (elCmdCode) elCmdCode.textContent = cmdParts.join("\n");
    if (elCopySim) {
      const oneLine = cmdParts.map(function (l) { return l.replace(/\s*\\$/, "").trim(); }).join(" ").replace("mkdir -p private patch-raccoon", "mkdir -p private && patch-raccoon");
      elCopySim.setAttribute("data-copy", oneLine);
    }
  }

  [elWorkloads, elThreats, elRouting].forEach(function (el) {
    if (el) {
      el.addEventListener("change", function () { renderWorkbench(true); });
    }
  });

  presetBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const p = btn.getAttribute("data-preset");
      if (!elWorkloads || !elThreats || !elRouting) return;
      if (p === "raw") {
        elWorkloads.checked = false;
        elThreats.checked = false;
        elRouting.checked = false;
      } else if (p === "workloads") {
        elWorkloads.checked = true;
        elThreats.checked = false;
        elRouting.checked = false;
      } else if (p === "threats") {
        elWorkloads.checked = false;
        elThreats.checked = true;
        elRouting.checked = false;
      } else {
        elWorkloads.checked = true;
        elThreats.checked = true;
        elRouting.checked = true;
      }
      renderWorkbench(true);
    });
  });

  renderWorkbench(false);

  /* ========================================================================
     7. Interactive Input-to-Output Dataflow & Deliverable Blueprint
     ======================================================================== */
  const DF_ITEMS = {
    "out-brief": {
      kind: "output",
      eyebrow: "Deliverable 01 · Human Triage Summary",
      title: "First-View Operator Brief (private/brief.txt)",
      desc: "Leads with distinct work counts, visible inventory uncertainty, largest grouped patch wins, and top P0/P1 action cards so an operator sees what truly matters in two minutes.",
      audience: "Security / platform triage operator",
      mode: "0600 private file (--output required)",
      flag: "--format brief --output private/brief.txt",
      inputs: ["in-scans", "in-workloads", "in-threats", "in-lineage"],
      stages: ["st-1", "st-2", "st-3", "st-4", "st-5"],
      sample: [
        "Work to review: changes | distinct scanner findings",
        "  Observed image patches: 4 | 4",
        "  Host patches: 2 | 3",
        "  No-fix mitigations: 2 | 1",
        "  Unknown-workload image patches: 20 | 20",
        "Largest grouped patch candidate: queue #7, 2 findings across 2 assets.",
        "",
        "Act now (P0) | demo-lib (reported 1.2.3 -> 1.2.4)",
        "  Where: web-prod (us-east-1 / web@sha256:aaaaaaaaaaaa) [deployment observed]",
        "  Action ID: d4e0c171dc05e71acf09"
      ].join("\n")
    },
    "out-handoff": {
      kind: "output",
      eyebrow: "Deliverable 02 · Zero-Leak Team Dossier",
      title: "Team-Scoped Markdown & CSV (private/shop.md · shop.csv)",
      desc: "Filters the queue strictly to one verified owner or change target (--handoff-owner shop), giving that team exact package fixes and verification steps without exposing sibling teams' assets.",
      audience: "Application or service team owner",
      mode: "0600 scoped Markdown or spreadsheet CSV",
      flag: "--format markdown --handoff-owner shop --output private/shop.md",
      inputs: ["in-scans", "in-workloads", "in-threats", "in-lineage"],
      stages: ["st-1", "st-2", "st-3", "st-4", "st-5"],
      sample: [
        "# Patch queue (Scoped to owner: shop)",
        "",
        "| Work | Changes | Distinct scanner findings |",
        "| --- | --- | --- |",
        "| Observed image patches | 1 | 1 |",
        "",
        "## P0_NOW PATCH",
        "  Package: example-lib (1.2.3 -> 1.2.4)",
        "  Change target: checkout/container · Asset: ghcr.io/example/checkout@sha256:dddd…",
        "  Verify: Rescan replacement digest & confirm in runtime inventory."
      ].join("\n")
    },
    "out-queue": {
      kind: "output",
      eyebrow: "Deliverable 03 · Machine-Verifiable Ledger",
      title: "Full Queue v3 & Trend Snapshot (queue.json · snapshot.json)",
      desc: "Preserves every ranked action, reason code, evidence tier, and stable 20-hex Action ID—enabling deterministic week-over-week comparison (--previous) and unexpected finding-drop alerts.",
      audience: "Offline automation & weekly trend comparison",
      mode: "0600 canonical JSON",
      flag: "--format json --output private/queue.json",
      inputs: ["in-scans", "in-workloads", "in-threats", "in-lineage", "in-policy"],
      stages: ["st-1", "st-2", "st-3", "st-4", "st-5"],
      sample: JSON.stringify({
        schema: "patch-raccoon/queue/v3",
        as_of: "2026-12-09T20:00:00+00:00",
        findings_ranked: 27,
        actions_total: 28,
        top_action: {
          id: "d4e0c171dc05e71acf09",
          priority: "P0_NOW",
          type: "PATCH",
          package: "demo-lib",
          target_version: "1.2.4",
          evidence_kind: "installed_file"
        }
      }, null, 2)
    },
    "out-metrics": {
      kind: "output",
      eyebrow: "Deliverable 04 · Privacy-Safe Telemetry",
      title: "Allowlisted Aggregate Metrics (metrics-jsonl)",
      desc: "Emits a single JSONL record containing only aggregate priority, action-type, and evidence-gap counters—guaranteed free of hostnames, account IDs, file paths, or CVE identifiers.",
      audience: "Engineering leadership & trend dashboards",
      mode: "Allowlisted stdout or appendable JSONL",
      flag: "--format metrics-jsonl",
      inputs: ["in-scans", "in-workloads", "in-threats"],
      stages: ["st-1", "st-2", "st-3", "st-4"],
      sample: JSON.stringify({
        schema: "patch-raccoon.metrics.v1",
        as_of: "2026-12-09T20:00:00+00:00",
        findings_ranked: 27,
        actions_total: 28,
        actions_by_priority: { P0_NOW: 3, P1_NEXT: 3, P2_VERIFY: 22, P3_PLAN: 0 },
        urgent_findings_outside_severity_top: 4,
        evidence_without_owner: 1
      }, null, 2)
    },
    "out-tickets": {
      kind: "output",
      eyebrow: "Deliverable 05 · Gated External Workflows",
      title: "Fail-Closed Routing, Ticket Plan & 0600 SQLite Receipts",
      desc: "Classifies owner routes offline, aborts grouped planning (exit 2) if any P0/P1 route is held, defaults outbound tickets to reference-only privacy, and tracks idempotent updates in a 0600 SQLite ledger.",
      audience: "GitHub Issues, GitLab, or Jira Cloud / Server",
      mode: "Offline plan + explicit SHA-256 approved apply",
      flag: "patch-raccoon route ... && patch-raccoon plan ...",
      inputs: ["in-scans", "in-workloads", "in-threats", "in-lineage", "in-policy"],
      stages: ["st-1", "st-2", "st-3", "st-4", "st-5"],
      sample: JSON.stringify({
        schema: "patch-raccoon/routing-preview/v1",
        urgent_gate: "FAIL_CLOSED_EXIT_2_IF_HELD",
        outbound_default: "visibility=confidential;detail=reference-only",
        sample_route: {
          id: "d4e0c171dc05e71acf09",
          priority: "P0_NOW",
          status: "review_required",
          review_reasons: ["base_lineage_unverified"]
        }
      }, null, 2)
    },
    "in-scans": {
      kind: "input",
      eyebrow: "Input 01 · Primary Findings Snapshot (Required)",
      title: "AWS Inspector, Trivy SchemaVersion 2, or Portable v1 JSON",
      desc: "Opened via nonblocking file-descriptor verification (O_NONBLOCK + S_ISREG) with byte ceilings. Normalizes package locators, advisories, reported fixes, and EC2 runtime observations.",
      audience: "Feeds all 5 outputs",
      mode: "Local regular file or verified capture directory",
      flag: "--findings export.json (or --findings-dir DIR)",
      inputs: ["in-scans"],
      outputs: ["out-brief", "out-handoff", "out-queue", "out-metrics", "out-tickets"],
      stages: ["st-1", "st-3", "st-4", "st-5"],
      sample: "# Quickest way to rank any supported local file:\numask 077 && mkdir -p private\npatch-raccoon local examples/inspector.json"
    },
    "in-workloads": {
      kind: "input",
      eyebrow: "Input 02 · Runtime Deployment Proof (Optional)",
      title: "ECS Tasks, Kubernetes Pods, and Host Workload Inventory",
      desc: "Joins scanned images to live workloads strictly by account, region, and immutable SHA-256 digest. Elevates public/live services above dormant registry archives and binds team change targets.",
      audience: "Enriches prioritization, grouping & team handoffs",
      mode: "Converted offline via patch-raccoon convert ecs|kubernetes",
      flag: "--workloads private/workloads.json",
      inputs: ["in-workloads"],
      outputs: ["out-brief", "out-handoff", "out-queue", "out-metrics", "out-tickets"],
      stages: ["st-1", "st-2", "st-3", "st-4"],
      sample: "patch-raccoon convert kubernetes \\\n  --observed-at \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" \\\n  --cluster prod-eks --output private/workloads.json private/pods.json"
    },
    "in-threats": {
      kind: "input",
      eyebrow: "Input 03 · Exploitation Intelligence (Optional)",
      title: "Local CISA KEV Catalog & Daily FIRST EPSS Snapshot",
      desc: "Identifies vulnerabilities actively exploited in the wild (KEV) or carrying high exploitation probability (EPSS >= 0.10), rescuing low-CVSS emergencies hidden outside raw top-20 lists.",
      audience: "Drives P0_NOW and P1_NEXT urgency tiers",
      mode: "Local JSON & .csv / .csv.gz snapshots (0 network calls)",
      flag: "--kev kev.json --epss epss.csv.gz",
      inputs: ["in-threats"],
      outputs: ["out-brief", "out-handoff", "out-queue", "out-metrics", "out-tickets"],
      stages: ["st-1", "st-3"],
      sample: "# Without --kev, KEV status stays explicitly 'unknown' (never assumed clean)\npatch-raccoon rank --findings examples/inspector.json \\\n  --kev examples/kev.json --epss examples/epss.csv \\\n  --output private/brief.txt --format brief"
    },
    "in-lineage": {
      kind: "input",
      eyebrow: "Input 04 · Build & Multi-Arch Provenance (Optional)",
      title: "OCI Index Digest Map, Package Graph & SLSA Base Lineage",
      desc: "Bridges multi-platform OCI index digests to scanned child manifests, walks transitive dependencies up to direct manifest introducers, and groups verified shared base-image rebuilds.",
      audience: "Prevents misrouted app vs. base-image tickets",
      mode: "Local JSON sidecars from build / SBOM provenance",
      flag: "--digest-map · --package-graph · --base-lineage",
      inputs: ["in-lineage"],
      outputs: ["out-brief", "out-handoff", "out-queue", "out-tickets"],
      stages: ["st-1", "st-2", "st-3", "st-4"],
      sample: "patch-raccoon rank --findings examples/inspector.json \\\n  --workloads examples/review-demos/workloads-index.json \\\n  --digest-map examples/review-demos/digest-map.json \\\n  --format brief --output private/oci-brief.txt"
    },
    "in-policy": {
      kind: "input",
      eyebrow: "Input 05 · Governance & Ownership Rules (Optional)",
      title: "SLA Policy Thresholds, Resource Tags & Routing Policy",
      desc: "Applies custom severity SLA windows (e.g. CRITICAL=15d, HIGH=30d), reconciles reviewed AWS resource tags, and maps actions deterministically to GitHub, GitLab, or Jira destinations.",
      audience: "Controls SLA breaches, routing & ticket plans",
      mode: "Saved in private/<setup>.json via patch-raccoon connect",
      flag: "--policy policy.json --routing-policy routing-policy.json",
      inputs: ["in-policy"],
      outputs: ["out-queue", "out-tickets"],
      stages: ["st-1", "st-3", "st-5"],
      sample: "{\n  \"sla_days\": { \"CRITICAL\": 15, \"HIGH\": 30 },\n  \"top\": 5\n}"
    }
  };

  const dfSchematic = document.getElementById("df-schematic");
  const dfSvg = document.getElementById("df-svg-wires");
  const dfEngineBox = document.getElementById("df-engine-core");
  const dfInBtns = Array.from(document.querySelectorAll("[data-df-in]"));
  const dfOutBtns = Array.from(document.querySelectorAll("[data-df-out]"));
  const dfStages = Array.from(document.querySelectorAll("[data-df-stage]"));

  const diEyebrow = document.getElementById("di-eyebrow");
  const diTitle = document.getElementById("di-title");
  const diDesc = document.getElementById("di-desc");
  const diAudience = document.getElementById("di-audience");
  const diMode = document.getElementById("di-mode");
  const diFlag = document.getElementById("di-flag");
  const diSample = document.getElementById("di-sample-pre");
  const diCopyBtn = document.getElementById("di-copy-btn");

  let selectedDfKey = "out-brief";

  function drawDataflowWires() {
    if (!dfSchematic || !dfSvg || !dfEngineBox) return;
    if (window.innerWidth <= 1024) {
      dfSvg.innerHTML = "";
      return;
    }
    const boardRect = dfSchematic.getBoundingClientRect();
    if (boardRect.width < 100) return;
    dfSvg.setAttribute("viewBox", "0 0 " + boardRect.width + " " + boardRect.height);

    const item = DF_ITEMS[selectedDfKey] || DF_ITEMS["out-brief"];
    const activeInputs = new Set(item.inputs || []);
    const activeOutputs = new Set(item.kind === "output" ? [selectedDfKey] : (item.outputs || []));

    const engRect = dfEngineBox.getBoundingClientRect();
    const engLeftX = engRect.left - boardRect.left;
    const engRightX = engRect.right - boardRect.left;
    const engCenterY = engRect.top - boardRect.top + engRect.height * 0.5;

    const paths = [];

    dfInBtns.forEach(function (btn, idx) {
      const id = btn.getAttribute("data-df-in");
      const r = btn.getBoundingClientRect();
      const x1 = r.right - boardRect.left;
      const y1 = r.top - boardRect.top + r.height * 0.5;
      const y2 = engCenterY + (idx - 2) * 18;
      const cx1 = x1 + (engLeftX - x1) * 0.52;
      const cx2 = engLeftX - (engLeftX - x1) * 0.42;
      const lit = activeInputs.has(id);
      paths.push({
        d: "M " + x1.toFixed(1) + " " + y1.toFixed(1) +
           " C " + cx1.toFixed(1) + " " + y1.toFixed(1) + ", " +
           cx2.toFixed(1) + " " + y2.toFixed(1) + ", " +
           engLeftX.toFixed(1) + " " + y2.toFixed(1),
        cls: lit ? "df-wire is-lit" : "df-wire",
        lit: lit
      });
    });

    dfOutBtns.forEach(function (btn, idx) {
      const id = btn.getAttribute("data-df-out");
      const r = btn.getBoundingClientRect();
      const x2 = r.left - boardRect.left;
      const y2 = r.top - boardRect.top + r.height * 0.5;
      const y1 = engCenterY + (idx - 2) * 18;
      const cx1 = engRightX + (x2 - engRightX) * 0.42;
      const cx2 = x2 - (x2 - engRightX) * 0.52;
      const lit = activeOutputs.has(id);
      paths.push({
        d: "M " + engRightX.toFixed(1) + " " + y1.toFixed(1) +
           " C " + cx1.toFixed(1) + " " + y1.toFixed(1) + ", " +
           cx2.toFixed(1) + " " + y2.toFixed(1) + ", " +
           x2.toFixed(1) + " " + y2.toFixed(1),
        cls: lit ? "df-wire is-lit-amber" : "df-wire",
        lit: lit
      });
    });

    /* Paint unlit background wires first, lit active wires on top */
    paths.sort(function (a, b) { return (a.lit ? 1 : 0) - (b.lit ? 1 : 0); });

    dfSvg.innerHTML = paths.map(function (p) {
      return '<path class="' + p.cls + '" d="' + p.d + '"/>';
    }).join("");
  }

  function selectDataflowNode(key) {
    const item = DF_ITEMS[key];
    if (!item) return;
    selectedDfKey = key;

    const activeInputs = new Set(item.inputs || []);
    const activeOutputs = new Set(item.kind === "output" ? [key] : (item.outputs || []));
    const activeStages = new Set(item.stages || []);

    dfInBtns.forEach(function (btn) {
      const id = btn.getAttribute("data-df-in");
      const isSel = key === id;
      const isConn = !isSel && activeInputs.has(id);
      btn.classList.toggle("is-selected", isSel);
      btn.classList.toggle("is-connected", isConn);
      btn.classList.toggle("is-dimmed", !isSel && !isConn);
      btn.setAttribute("aria-pressed", isSel ? "true" : "false");
    });

    dfOutBtns.forEach(function (btn) {
      const id = btn.getAttribute("data-df-out");
      const isSel = key === id;
      const isConn = !isSel && activeOutputs.has(id);
      btn.classList.toggle("is-selected", isSel);
      btn.classList.toggle("is-connected", isConn);
      btn.classList.toggle("is-dimmed", !isSel && !isConn);
      btn.setAttribute("aria-pressed", isSel ? "true" : "false");
    });

    dfStages.forEach(function (st) {
      const id = st.getAttribute("data-df-stage");
      const on = activeStages.has(id);
      st.classList.toggle("is-active-stage", on);
      st.classList.toggle("is-dimmed", !on);
    });

    if (diEyebrow) diEyebrow.textContent = item.eyebrow;
    if (diTitle) diTitle.textContent = item.title;
    if (diDesc) diDesc.textContent = item.desc;
    if (diAudience) diAudience.textContent = item.audience;
    if (diMode) diMode.textContent = item.mode;
    if (diFlag) diFlag.textContent = item.flag;
    if (diSample) diSample.textContent = item.sample;
    if (diCopyBtn) diCopyBtn.setAttribute("data-copy", item.sample);

    drawDataflowWires();
  }

  dfInBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      selectDataflowNode(btn.getAttribute("data-df-in"));
    });
  });

  dfOutBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      selectDataflowNode(btn.getAttribute("data-df-out"));
    });
  });

  if (dfSchematic) {
    selectDataflowNode("out-brief");
    window.addEventListener("resize", drawDataflowWires);
    if ("ResizeObserver" in window) {
      const ro = new ResizeObserver(function () { drawDataflowWires(); });
      ro.observe(dfSchematic);
    }
  }

  /* ========================================================================
     8. Interactive End-to-End Setup Configurator (Source × Runtime × Target)
     ======================================================================== */
  const setupState = {
    source: "file",
    runtime: "ecs",
    dest: "local"
  };

  const setupPickerBtns = Array.from(document.querySelectorAll(".seg-btn[data-setup-axis]"));
  const elTrustAuth = document.getElementById("setup-trust-auth");
  const elTrustNet = document.getElementById("setup-trust-net");
  const elCopyAllSetup = document.getElementById("copy-full-setup-btn");

  function renderSetupSteps() {
    const src = setupState.source;
    const rt = setupState.runtime;
    const dst = setupState.dest;

    /* 1. Least-Privilege & Network Boundary Summary */
    const authParts = [];
    if (src === "aws") authParts.push("AWS SSO reader (inspector2:ListFindings)");
    if (rt === "ecs") authParts.push("ECS reader (ecs:ListTasks, ecs:DescribeTasks)");
    if (rt === "k8s") authParts.push("kubectl Pod read in 1 namespace");
    if (dst === "github") authParts.push("gh CLI Issues write on private repo");
    if (dst === "jira") authParts.push("0600 <site>.netrc in PATCH_RACCOON_JIRA_NETRC_DIR");
    if (dst === "gitlab") authParts.push("glab session with Issues/Notes write");

    if (elTrustAuth) {
      elTrustAuth.textContent = authParts.length
        ? authParts.join(" + ")
        : "0 cloud credentials or tracker tokens required";
    }
    if (elTrustNet) {
      elTrustNet.textContent = (src === "aws" || dst !== "local")
        ? "Ranking & planning stay 100% offline; collection/delivery run as separate explicit commands"
        : "100% air-gapped end to end (0 outbound network calls)";
    }

    /* Phase 1: Workspace & Smoke-Test */
    const p1Cmd = [
      "python3 -m venv .venv && . .venv/bin/activate",
      "python -m pip install .",
      "umask 077 && mkdir -p private",
      "patch-raccoon demo"
    ].join("\n");

    /* Phase 2: Collect & Convert Scoped Evidence */
    const p2Lines = ["umask 077 && mkdir -p private"];
    const p2Chips = [];
    let p2Boundary = "100% Offline";
    let p2IsNet = false;
    let findingsFlag = "--file private/findings.json";

    if (src === "file") {
      p2Lines.push("# Place your Trivy SchemaVersion 2, Inspector, or Portable JSON in private/:");
      p2Lines.push("cp /path/to/scanner-export.json private/findings.json");
      p2Chips.push("private/findings.json");
    } else if (src === "aws") {
      p2Boundary = "Read-Only AWS CLI Capture";
      p2IsNet = true;
      p2Lines.push("# Authenticate short-lived reader session & collect verified Inspector pages:");
      p2Lines.push("aws sso login --profile raccoon-read");
      p2Lines.push("patch-raccoon collect --profile raccoon-read --region us-east-1 \\");
      p2Lines.push("  --filters private/scope-filters.json --expect-total \"$EXPECTED_TOTAL\" \\");
      p2Lines.push("  --destination private/capture-01");
      findingsFlag = "--capture private/capture-01";
      p2Chips.push("private/capture-01/ (verified pages)");
    } else {
      p2Lines.push("# Convert local GCP Artifact Analysis v1 occurrences offline (no credentials needed):");
      p2Lines.push("patch-raccoon convert gcp --image us-docker.pkg.dev/proj/repo/web@sha256:... \\");
      p2Lines.push("  --output-name gcp-findings raw-gcp-occurrences.json");
      findingsFlag = "--file private/gcp-findings.json";
      p2Chips.push("private/gcp-findings.json (0600)");
    }

    if (rt === "ecs") {
      p2Lines.push("");
      p2Lines.push("# Convert ECS ListTasks + DescribeTasks exports into digest-bound workload inventory:");
      p2Lines.push("patch-raccoon convert ecs \\");
      p2Lines.push("  --observed-at \"$(cat private/ecs-capture/observed-at.txt)\" \\");
      p2Lines.push("  --listed-tasks private/ecs-capture/listed.json \\");
      p2Lines.push("  --output private/workloads.json private/ecs-capture/describe-*.json");
      p2Chips.push("private/workloads.json (0600)");
    } else if (rt === "k8s") {
      p2Lines.push("");
      p2Lines.push("# Convert single-namespace Kubernetes Pod JSON into digest-bound workload inventory:");
      p2Lines.push("patch-raccoon convert kubernetes \\");
      p2Lines.push("  --observed-at \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" \\");
      p2Lines.push("  --cluster prod-cluster --output private/workloads.json private/pods.json");
      p2Chips.push("private/workloads.json (0600)");
    } else {
      p2Lines.push("# Optional later: add --workloads from ECS or Kubernetes to separate live vs. dormant images.");
    }
    const p2Cmd = p2Lines.join("\n");

    /* Phase 3: Save Setup & Generate Private Queue + Scoped Handoffs */
    const p3Lines = ["umask 077"];
    const connectParts = ["patch-raccoon connect"];
    if (src === "aws") {
      connectParts.push("  --source aws --profile raccoon-read --region us-east-1 --account 111111111111");
    } else {
      connectParts.push("  --source file " + findingsFlag);
    }
    if (rt !== "none") {
      connectParts.push("  --workloads private/workloads.json");
    }
    connectParts.push("  --kev private/kev.json --epss private/epss.csv.gz");
    connectParts.push("  --policy examples/setups/policy.json");

    if (dst === "local") {
      connectParts.push("  --destination none --save team-pilot");
    } else if (dst === "github") {
      connectParts.push("  --target github:sample-org/security-review --save team-pilot");
    } else if (dst === "jira") {
      connectParts.push("  --target 'jira:sample-team.atlassian.net/SEC/10001' --save team-pilot");
    } else {
      connectParts.push("  --target gitlab:sample-group/security/review --save team-pilot");
    }

    p3Lines.push(connectParts.join(" \\\n"));
    p3Lines.push("");
    if (src === "aws") {
      p3Lines.push("patch-raccoon run team-pilot --capture private/capture-01");
    } else {
      p3Lines.push("patch-raccoon run team-pilot");
    }
    const p3Cmd = p3Lines.join("\n");
    const p3Chips = ["private/team-pilot.json (0600)", "private/runs/<timestamp>/brief.txt", "private/runs/<timestamp>/queue.json"];

    /* Phase 4: Weekly Verification & Optional Gated Ticket Delivery */
    const p4Lines = [];
    const p4Chips = [];
    let p4Boundary = "100% Offline Verification";
    let p4IsNet = false;

    if (dst === "local") {
      p4Lines.push("# Export a zero-leak Markdown handoff scoped to a single engineering owner:");
      p4Lines.push("patch-raccoon rank " + (src === "aws" ? "--findings-dir private/capture-01" : ("--findings " + findingsFlag.replace("--file ", ""))) +
        (rt !== "none" ? " \\\n  --workloads private/workloads.json" : "") +
        " \\\n  --format markdown --handoff-owner web --output private/web-handoff.md");
      p4Lines.push("");
      p4Lines.push("# Emit privacy-safe aggregate metrics (0 asset names or CVEs) for weekly tracking:");
      p4Lines.push("patch-raccoon rank " + (src === "aws" ? "--findings-dir private/capture-01" : ("--findings " + findingsFlag.replace("--file ", ""))) +
        " --format metrics-jsonl >> private/weekly-metrics.jsonl");
      p4Chips.push("private/web-handoff.md (0600)", "private/weekly-metrics.jsonl");
    } else {
      const targetSpec = dst === "github"
        ? "github:sample-org/security-review"
        : (dst === "jira" ? "jira:sample-team.atlassian.net/SEC/10001" : "gitlab:sample-group/security/review");
      p4Boundary = "Offline Plan → Explicit Approved Write";
      p4IsNet = true;
      p4Lines.push("# 1. Build fail-closed grouped ticket plan offline (exits 2 if any P0/P1 route is held):");
      p4Lines.push("patch-raccoon plan team-pilot --only '" + targetSpec + "' \\");
      p4Lines.push("  --queue \"$RUN_DIR/queue.json\" --minimum-priority P1 --cap 10 --out weekly-review");
      p4Lines.push("");
      p4Lines.push("# 2. Inspect private/ticket-review-weekly-review.json, prepare approval, then apply (2xx-only, no proxy):");
      p4Lines.push("patch-raccoon deliver prepare team-pilot --only '" + targetSpec + "' \\");
      p4Lines.push("  --plan private/ticket-review-weekly-review.json --approval private/approval.json \\");
      p4Lines.push("  --sha256 \"$REVIEWED_PLAN_SHA256\"");
      p4Lines.push("patch-raccoon deliver apply team-pilot --only '" + targetSpec + "' \\");
      p4Lines.push("  --plan private/ticket-review-weekly-review.json --approval private/approval.json \\");
      p4Lines.push("  --sha256 \"$REVIEWED_PLAN_SHA256\"");
      p4Chips.push("private/ticket-review-weekly-review.json", "private/approval.json", "0600 SQLite observation ledger");
    }
    const p4Cmd = p4Lines.join("\n");

    function updatePhaseDom(num, cmd, boundaryText, isNet, chips) {
      const codeEl = document.getElementById("e2e-code-" + num);
      const copyEl = document.getElementById("e2e-copy-" + num);
      const bndEl = document.getElementById("e2e-boundary-" + num);
      const chipsEl = document.getElementById("e2e-chips-" + num);
      if (codeEl) codeEl.textContent = cmd;
      if (copyEl) copyEl.setAttribute("data-copy", cmd);
      if (bndEl) {
        bndEl.textContent = boundaryText;
        bndEl.className = "e2e-phase-boundary" + (isNet ? " is-network" : "");
      }
      if (chipsEl && chips) {
        chipsEl.innerHTML = "";
        const lbl = document.createElement("span");
        lbl.className = "artifact-chip-lbl";
        lbl.textContent = "Creates:";
        chipsEl.appendChild(lbl);
        chips.forEach(function (c) {
          const span = document.createElement("span");
          span.className = "artifact-chip";
          span.textContent = c;
          chipsEl.appendChild(span);
        });
      }
    }

    updatePhaseDom(1, p1Cmd, "100% Offline", false, [".venv/", "private/ (0700)"]);
    updatePhaseDom(2, p2Cmd, p2Boundary, p2IsNet, p2Chips);
    updatePhaseDom(3, p3Cmd, "100% Offline Engine", false, p3Chips);
    updatePhaseDom(4, p4Cmd, p4Boundary, p4IsNet, p4Chips);

    if (elCopyAllSetup) {
      const fullScript = [
        "# Phase 1: Install & Smoke-Test",
        p1Cmd,
        "",
        "# Phase 2: Capture & Convert Scoped Inputs",
        p2Cmd,
        "",
        "# Phase 3: Save Setup & Rank Offline",
        p3Cmd,
        "",
        "# Phase 4: Handoffs & Approved Delivery",
        p4Cmd
      ].join("\n");
      elCopyAllSetup.setAttribute("data-copy", fullScript);
    }
  }

  setupPickerBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const axis = btn.getAttribute("data-setup-axis");
      const val = btn.getAttribute("data-setup-val");
      if (!axis || !val) return;
      setupState[axis] = val;
      setupPickerBtns.forEach(function (b) {
        if (b.getAttribute("data-setup-axis") === axis) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        }
      });
      renderSetupSteps();
    });
  });

  if (setupPickerBtns.length) {
    renderSetupSteps();
  }

  /* ========================================================================
     9. Delegated Clipboard Copy Handler
     ======================================================================== */
  document.addEventListener("click", function (ev) {
    const btn = ev.target && ev.target.closest ? ev.target.closest(".copy-btn") : null;
    if (!btn) return;
    const text = btn.getAttribute("data-copy") || "";
    if (!text || !navigator.clipboard || !navigator.clipboard.writeText) return;
    navigator.clipboard.writeText(text).then(function () {
      const prev = btn.textContent;
      btn.textContent = "Copied";
      btn.setAttribute("data-copied", "true");
      setTimeout(function () {
        btn.textContent = prev;
        btn.removeAttribute("data-copied");
      }, 1400);
    });
  });

  /* ========================================================================
     9. Smart GitHub Pages Markdown Link Resolver (Air-Gap Offline Safe)
     When opened locally via file://, relative .md links resolve locally.
     When hosted on *.github.io/<repo>/, upgrade .md references to rendered
     GitHub repository views so zero links ever 404 or dump raw unstyled text.
     ======================================================================== */
  if (/\.github\.io$/i.test(window.location.hostname)) {
    const owner = window.location.hostname.replace(/\.github\.io$/i, "");
    const segs = window.location.pathname.split("/").filter(Boolean);
    const repo = segs[0] || "patch-raccoon";
    const repoBase = "https://github.com/" + owner + "/" + repo;

    document.querySelectorAll("a[href$='.md'], a[href*='.md#']").forEach(function (a) {
      const raw = a.getAttribute("href") || "";
      if (/^[a-z]+:/i.test(raw)) return;
      const parts = raw.split("#");
      const relPath = parts[0];
      const hash = parts[1] ? "#" + parts[1] : "";
      if (relPath === "../README.md") {
        a.setAttribute("href", repoBase + (hash || "#readme"));
      } else if (relPath.indexOf("../") === 0) {
        a.setAttribute("href", repoBase + "/blob/main/" + relPath.slice(3) + hash);
      } else {
        a.setAttribute("href", repoBase + "/blob/main/docs/" + relPath + hash);
      }
    });

    const repoHomeLink = document.getElementById("nav-repo-link");
    if (repoHomeLink) {
      repoHomeLink.setAttribute("href", repoBase);
    }
  }
})();
