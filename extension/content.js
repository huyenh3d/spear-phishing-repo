(() => {
  const processed = new WeakMap();
  const bannerHosts = new WeakMap();
  const LIMIT = 20000;
  const normalize = (s) => (s || "").trim().replace(/\s+/g, " ");
  const address = (el) => el?.getAttribute("email") || "";
  const rawHostnameFromHref = (href) => {
    try {
      const raw = String(href || "");
      const match = raw.match(/^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#]+)/i);
      if (!match) return null;
      let authority = match[1].split("@").pop();
      if (authority.startsWith("[")) return authority.slice(0, authority.indexOf("]") + 1);
      authority = authority.replace(/:\d+$/, "");
      try { authority = decodeURIComponent(authority); } catch { /* Keep the raw hostname for display. */ }
      return authority.toLowerCase().replace(/\.$/, "");
    } catch {
      return null;
    }
  };
  const domainFromUrl = (href) => {
    try {
      return rawHostnameFromHref(href) || new URL(href).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return null;
    }
  };

  function formatDomainAnalysis(analyses) {
    const messages = {
      userinfo_present: "URL có thông tin đăng nhập trước tên miền",
      http_scheme: "Kết nối không dùng HTTPS",
      nondefault_port: "URL dùng cổng kết nối khác mặc định",
      ip_host: "Dùng địa chỉ IP thay cho tên miền",
      idn_punycode: "Tên miền dùng ký tự quốc tế/punycode; cần kiểm tra cách hiển thị",
      mixed_script: "Một nhãn tên miền trộn nhiều hệ chữ Latin/Hy Lạp/Cyrillic",
      unicode_skeleton_change: "Ký tự Unicode biến đổi khi chuẩn hóa Unicode Skeleton",
      unknown_registrable_domain: "Không xác định được tên miền đăng ký theo PSL ngoại tuyến",
      many_subdomain_levels: "Tên miền có nhiều cấp tên miền con",
      long_url: "URL dài bất thường",
      visual_homograph: "Unicode Skeleton trùng với tên miền thương hiệu tham chiếu",
      near_spelling: "Tên miền gần giống cách viết của thương hiệu tham chiếu",
      different_suffix: "Dùng tên thương hiệu nhưng phần đuôi tên miền khác",
      brand_combination: "Tên thương hiệu được ghép vào tên miền khác",
      protected_domain_in_subdomain: "Tên thương hiệu chỉ xuất hiện ở tên miền con, không phải tên miền đăng ký chính"
    };
    return (analyses || []).map(item => {
      const signals = item.signals || [];
      return {
        host: item.host_ascii || item.host_unicode || "Tên miền không xác định",
        displayHost: item.host_unicode || item.host_ascii || "Tên miền không xác định",
        reasons: signals.map(signal => {
          const reason = messages[signal.code] || signal.reason || signal.code;
          const details = signal.details;
          if (signal.code === "visual_homograph" && details) {
            return `${reason}: “${details.observed_label}” có Unicode Skeleton “${details.unicode_skeleton}”, trùng ${signal.reference}`;
          }
          if (signal.code === "unicode_skeleton_change" && details) {
            return `${reason}: “${details.observed_label}” → “${details.unicode_skeleton}”`;
          }
          if (signal.code === "near_spelling" && details) {
            return `${reason}: “${details.observed_label}” cách “${details.reference_label}” ${details.edit_distance} phép sửa (${details.algorithm})`;
          }
          return signal.reference ? `${reason} (đối chiếu: ${signal.reference})` : reason;
        }),
        suspicious: signals.some(signal => signal.level === "review" || signal.level === "high")
      };
    }).filter(item => item.reasons.length);
  }

  function extractEmail(card) {
    const bodyEl = card.querySelector(".a3s");
    const fromEl = card.querySelector(".gD[email]");
    if (!bodyEl || !fromEl || !bodyEl.innerText.trim()) return null;

    const body = bodyEl.innerText.slice(0, LIMIT);
    const senderEmail = address(fromEl);
    const senderName = normalize(fromEl.getAttribute("name") || fromEl.textContent);
    const subject = normalize(document.querySelector("h2.hP")?.innerText || "");
    // Gmail thường ẩn chi tiết To/Cc; bản DOM MVP chỉ lấy được khi chúng có mặt.
    const recipientEls = [...card.querySelectorAll(".g2[email], .gE[email]")];
    const recipients = [...new Set(recipientEls.map(address).filter(Boolean))];
    const links = [...bodyEl.querySelectorAll("a[href]")]
      .map(a => ({
        text: normalize(a.innerText).slice(0, 150),
        href: a.href,
        raw_href: a.getAttribute("href") || a.href,
        domain_url: domainFromUrl(a.href)
      }))
      .filter(a => /^https?:\/\//i.test(a.href))
      .slice(0, 50);
    const domainUrls = [...new Set(links.map(link => link.domain_url).filter(Boolean))];
    const attachments = [...card.querySelectorAll(".aQH .aV3, .aQH .aQy, [download]")]
      .map(el => normalize(el.getAttribute("download") || el.getAttribute("title") || el.innerText))
      .filter(Boolean).slice(0, 30);

    return {
      sender: {name: senderName, email: senderEmail},
      recipients: {to: recipients},
      subject, body, urls: links, domain_url: domainUrls, attachments
    };
  }

  function banner(card) {
    let host = bannerHosts.get(card);
    if (!host || !host.isConnected) {
      host = document.createElement("div");
      host.className = "sp-detector-banner-host";
      host.style.cssText = "display:block;width:100%;max-width:100%;min-width:0;box-sizing:border-box;flex:0 0 100%;align-self:stretch;";

      // Migrate a banner created by an older version of the extension.
      const legacyNode = card.querySelector(":scope > .sp-detector-banner");
      if (legacyNode) host.appendChild(legacyNode);

      if (card.parentElement) card.parentElement.insertBefore(host, card);
      else card.insertBefore(host, card.firstChild);
      bannerHosts.set(card, host);
    }

    let node = host.querySelector(":scope > .sp-detector-banner");
    if (!node) {
      node = document.createElement("div");
      node.className = "sp-detector-banner";
      node.style.cssText = "display:block;width:100%;max-width:100%;box-sizing:border-box;margin:10px 0;padding:12px 15px;border:1px solid #ccc;border-left:5px solid #64748b;border-radius:8px;background:#f8fafc;color:#172033;font:14px Arial,sans-serif;white-space:pre-wrap;overflow-wrap:anywhere;";
      host.appendChild(node);
    }
    return node;
  }

  function paint(card, kind, title, detail) {
    const node = banner(card);
    const palette = {working: ["#64748b", "#f8fafc"], legit: ["#16a34a", "#f0fdf4"], suspicious: ["#dc2626", "#fef2f2"], error: ["#d97706", "#fffbeb"]};
    const [border, bg] = palette[kind] || palette.working;
    node.style.borderLeftColor = border;
    node.style.background = bg;
    node.replaceChildren();
    const message = document.createElement("div");
    message.textContent = `${title}${detail ? "\n" + detail : ""}`;
    node.appendChild(message);

  }

  function logModelInput(data) {
    // The content script runs in Gmail's page, so this appears in Gmail DevTools.
    // Keep a copy on window as well, making it easy to inspect or copy as JSON.
    window.__spearLastModelInput = data;
    console.groupCollapsed("[Spear MVP] data sent to BamiBERT");
    console.log(data);
    console.log("JSON:", JSON.stringify(data, null, 2));
    console.groupEnd();
  }

  async function scan() {
    // Mỗi .adn là một email trong conversation; không phân tích email đang thu gọn.
    const cards = document.querySelectorAll(".adn");
    for (const card of cards) {
      if (!card.isConnected || !card.querySelector(".a3s")) continue;
      const data = extractEmail(card);
      if (!data) continue;
      const signature = JSON.stringify(data);
      if (processed.get(card) === signature) continue;
      processed.set(card, signature);
      paint(card, "working", "Đang phân tích bằng BamiBERT…", "Backend cục bộ: 127.0.0.1:8000");
      try {
        logModelInput(data);
        const response = await chrome.runtime.sendMessage({type: "CLASSIFY_EMAIL", email: data});
        if (!card.isConnected || processed.get(card) !== signature) continue;
        if (!response?.ok) throw new Error(response?.error || "Không nhận được phản hồi");
        const result = response.result;
        const modelLabel = result.model_label || (result.label === "suspicious" ? "phishing" : result.label);
        const modelKind = modelLabel === "legit" ? "legit" : "suspicious";
        const titles = {
          legit: "Chưa phát hiện dấu hiệu lừa đảo",
          phishing: "Cảnh báo: Phishing",
          spear_phishing: "Cảnh báo: Spear Phishing"
        };
        const score = Number(result.risk_score);
        const scoreText = Number.isFinite(score)
          ? `Điểm nghi ngờ: ${score.toFixed(1)}/100`
          : "Chưa có điểm nghi ngờ";
        const scores = result.class_scores;
        const scoresText = scores
          ? `Legit: ${(100 * Number(scores.legit)).toFixed(1)}%, Phishing: ${(100 * Number(scores.phishing)).toFixed(1)}%, Spear Phishing: ${(100 * Number(scores.spear_phishing)).toFixed(1)}%`
          : "";
        const domainUrls = Array.isArray(result.domain_url)
          ? result.domain_url
          : (Array.isArray(data.domain_url) ? data.domain_url : []);
        const domainText = domainUrls.length
          ? `Domain URL: ${domainUrls.join(", ")}`
          : "Domain URL: Không phát hiện URL trong email";
        const senderDomain = data.sender.email.split("@").pop() || "chưa xác định";
        const urlConcerns = formatDomainAnalysis(result.domain_analysis);
        const urlSpoofingConcern = urlConcerns.some(item => item.suspicious);
        console.log("[Spear MVP] URL assessment (PSL + Unicode Skeleton + edit distance):", result.domain_analysis);
        const kind = urlSpoofingConcern ? "suspicious" : modelKind;
        const urlAssessment = urlConcerns.length
          ? `Phát hiện dấu hiệu cần kiểm tra:\n${urlConcerns.map(item => `${item.displayHost}: ${item.reasons.join("; ")}`).join("\n")}`
          : "Không phát hiện nghi ngờ.";
        const title = urlSpoofingConcern
          ? "Cảnh báo: URL có dấu hiệu giả mạo thương hiệu"
          : (urlConcerns.length ? "Cần kiểm tra URL" : (titles[modelLabel] || "Kết quả BamiBERT"));
        paint(card, kind, title,
          `Nhãn BamiBERT: ${titles[modelLabel] || modelLabel}\n${scoreText}\n${scoresText}\n\nTên miền người gửi: ${senderDomain}\n${domainText}\nĐánh giá URL/domain: ${urlAssessment}\n`);
        console.log("[Spear MVP] predicted label:", modelLabel);
      } catch (err) {
        paint(card, "error", "Không kết nối được FastAPI", String(err.message || err));
        console.error("[Spear MVP]", err);
      }
    }
  }

  let scheduled = false;
  function scheduleScan() {
    if (scheduled) return;
    scheduled = true;
    setTimeout(() => {scheduled = false; scan();}, 450);
  }
  const observer = new MutationObserver(scheduleScan);
  observer.observe(document.body, {subtree: true, childList: true, characterData: true});
  scheduleScan();
  console.log("[Spear MVP] content script loaded - URL analysis via backend PSL/Skeleton/edit-distance");
})();
