chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== "CLASSIFY_EMAIL" || !sender.tab?.url?.startsWith("https://mail.google.com/")) return;

  (async () => {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 25000);
      let response;
      try {
        response = await fetch("http://127.0.0.1:8000/predict", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify(message.email),
          signal: controller.signal
        });
      } finally {
        clearTimeout(timeout);
      }
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      sendResponse({ok: true, result: await response.json()});
    } catch (error) {
      sendResponse({ok: false, error: error.message || String(error)});
    }
  })();
  return true;
});
