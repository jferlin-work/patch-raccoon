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
     7. Operator Workflow Recipe Builder
     ======================================================================== */
  const RECIPES = {
    demo: {
      title: "Zero-Account Offline Demo (5 Seconds)",
      desc: "Runs the bundled 27-finding synthetic fixture in-memory with zero network calls, zero credentials, and zero third-party packages.",
      cmd: "python3 -m venv .venv && . .venv/bin/activate\npython -m pip install .\npatch-raccoon demo"
    },
    local: {
      title: "Rank a Local Trivy or Inspector Export",
      desc: "Turns any regular-file Inspector, Trivy, or portable JSON snapshot into an owner-only (0600) private brief.",
      cmd: "umask 077 && mkdir -p private\npatch-raccoon local examples/trivy-dependencies.json\n# Or write a private 0600 brief explicitly:\npatch-raccoon rank --findings examples/inspector.json \\\n  --workloads examples/workloads.json \\\n  --kev examples/kev.json --epss examples/epss.csv \\\n  --as-of \"$(cat examples/as-of.txt)\" \\\n  --format brief --output private/brief.txt"
    },
    oci: {
      title: "Multi-Platform OCI Index & Digest Resolution",
      desc: "Resolves scanned child platform manifests (linux/amd64) against running OCI index digests without trusting mutable image tags.",
      cmd: "umask 077 && mkdir -p private\npatch-raccoon rank --findings examples/inspector.json \\\n  --workloads examples/review-demos/workloads-index.json \\\n  --digest-map examples/review-demos/digest-map.json \\\n  --kev examples/kev.json \\\n  --as-of \"$(cat examples/as-of.txt)\" \\\n  --format brief --output private/oci-brief.txt"
    },
    handoff: {
      title: "Scoped Team Handoff & Fail-Closed Routing Preview",
      desc: "Generates a team-scoped Markdown handoff (0600) and a routing preview that holds unverified urgent OS base-image patches.",
      cmd: "umask 077 && mkdir -p private\npatch-raccoon route --findings examples/inspector.json \\\n  --workloads examples/workloads.json --kev examples/kev.json \\\n  --as-of \"$(cat examples/as-of.txt)\" \\\n  --routing-policy examples/setups/routing-policy.json \\\n  --output private/routing.json\n\npatch-raccoon rank --findings examples/portable.json \\\n  --workloads examples/workloads.json \\\n  --as-of \"$(cat examples/as-of.txt)\" \\\n  --format markdown --handoff-owner shop \\\n  --output private/shop.md"
    },
    weekly: {
      title: "Guided Weekly Pilot & Cryptographic Receipt Check",
      desc: "Runs a repeatable private weekly preview under a single evaluation timestamp and verifies the resulting receipt hash offline.",
      cmd: "umask 077 && mkdir -p private\npatch-raccoon connect --source file \\\n  --file examples/inspector.json \\\n  --workloads examples/workloads.json \\\n  --kev examples/kev.json --epss examples/epss.csv \\\n  --policy examples/setups/policy.json \\\n  --destination none --save pilot\n\npatch-raccoon run pilot"
    }
  };

  const recipeBtns = Array.from(document.querySelectorAll(".recipe-btn[data-recipe]"));
  const recipeTitle = document.getElementById("recipe-title");
  const recipeDesc = document.getElementById("recipe-desc");
  const recipeCode = document.getElementById("recipe-code");
  const recipeCopy = document.getElementById("recipe-copy-btn");

  recipeBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const key = btn.getAttribute("data-recipe") || "demo";
      const rec = RECIPES[key];
      if (!rec) return;
      recipeBtns.forEach(function (b) {
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      if (recipeTitle) recipeTitle.textContent = rec.title;
      if (recipeDesc) recipeDesc.textContent = rec.desc;
      if (recipeCode) recipeCode.textContent = rec.cmd;
      if (recipeCopy) recipeCopy.setAttribute("data-copy", rec.cmd);
    });
  });

  /* ========================================================================
     8. Clipboard Copy Buttons
     ======================================================================== */
  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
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
