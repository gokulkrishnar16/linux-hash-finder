/**
 * Cross-browser MV3 service worker / event page for webpage right-click actions.
 * Minimal permissions: contextMenus + storage only (zero host permissions or telemetry).
 */

const ext = globalThis.browser || globalThis.chrome;

const MENU_ITEMS = [
  { id: "hf_hash", title: "Hash Selection (SHA-256 / MD5)" },
  { id: "hf_verify", title: "Use as Expected Checksum" },
  { id: "hf_identify", title: "Identify Hash Format" },
  { id: "hf_decode", title: "Decode (Base64 / Hex / URL / JWT)" },
];

function registerContextMenus() {
  if (!ext || !ext.contextMenus) return;
  ext.contextMenus.removeAll(() => {
    for (const item of MENU_ITEMS) {
      ext.contextMenus.create({
        id: item.id,
        title: item.title,
        contexts: ["selection"],
      });
    }
  });
}

if (ext && ext.runtime) {
  ext.runtime.onInstalled.addListener(registerContextMenus);
  ext.runtime.onStartup?.addListener(registerContextMenus);
}

if (ext && ext.contextMenus) {
  ext.contextMenus.onClicked.addListener(async (info) => {
    const selected = String(info.selectionText || "").trim();
    if (!selected) return;

    let action = "hash";
    if (info.menuItemId === "hf_verify") action = "verify";
    else if (info.menuItemId === "hf_identify") action = "identify";
    else if (info.menuItemId === "hf_decode") action = "decode";

    await ext.storage.local.set({
      pendingContextAction: {
        action,
        text: selected.slice(0, 50000),
        createdAt: Date.now(),
      },
    });

    try {
      if (ext.action && typeof ext.action.openPopup === "function") {
        await ext.action.openPopup();
        return;
      }
    } catch {
      // Fallback to small popup window when openPopup is unavailable
    }

    if (ext.windows && typeof ext.windows.create === "function") {
      await ext.windows.create({
        url: ext.runtime.getURL("popup.html?context=1"),
        type: "popup",
        width: 500,
        height: 640,
      });
    }
  });
}
