import {
  acceptedCategory,
  type CookieConsentConfig,
  getCookie,
  run,
  validConsent,
} from "vanilla-cookieconsent";
import {
  consentCategories,
  consentCookieName,
  consentLanguage,
  cookiePath,
} from "../../data/cookies";
import { createAnalytics } from "./analytics";

const host = document.querySelector<HTMLElement>("[data-cookie-consent]");
const analytics = createAnalytics(host?.dataset.analyticsId ?? "");
const consentUpdates =
  typeof BroadcastChannel === "undefined"
    ? null
    : new BroadcastChannel(consentCookieName);

function refreshConsent() {
  // An unanswered notice differs from a choice to reject optional services.
  const saved = getCookie("categories");
  const valid = validConsent();
  const changed = (category: string) =>
    saved?.includes(category) !==
    (valid ? acceptedCategory(category) : undefined);
  if (Object.keys(consentCategories).some(changed)) location.reload();
}

function syncConsent() {
  return analytics.update(acceptedCategory("analytics"));
}

export async function setupConsent(
  onModalReady?: CookieConsentConfig["onModalReady"],
) {
  await run({
    root: host,
    mode: "opt-in",
    revision: 1,
    manageScriptTags: false,
    cookie: {
      name: consentCookieName,
      domain: "",
      path: cookiePath,
      expiresAfterDays: 365,
      sameSite: "Lax",
    },
    guiOptions: {
      consentModal: {
        layout: "box wide",
        position: "bottom center",
        equalWeightButtons: true,
      },
      preferencesModal: { layout: "box", equalWeightButtons: true },
    },
    onModalReady({ modalName, modal }) {
      if (modalName === "consentModal") {
        // Keep page controls and dialogs clear of the fixed notice as it wraps.
        new ResizeObserver(() => {
          document.documentElement.style.setProperty(
            "--consent-height",
            `${modal.offsetHeight}px`,
          );
        }).observe(modal);
        // Let Tab leave the notice. Only the preferences dialog traps focus.
        modal.addEventListener("keydown", (event) => {
          if (event.key === "Tab") event.stopPropagation();
        });
      }
      onModalReady?.({ modal, modalName });
    },
    onFirstConsent: () => consentUpdates?.postMessage(null),
    onConsent: syncConsent,
    onChange: () => {
      consentUpdates?.postMessage(null);
      if (syncConsent()) location.reload();
    },
    categories: {
      ...consentCategories,
      analytics: {
        ...consentCategories.analytics,
        autoClear: { cookies: analytics.cookies },
      },
    },
    language: consentLanguage,
  });

  // CookieConsent adds aria-haspopup only to triggers it binds.
  for (const button of document.querySelectorAll<HTMLButtonElement>(
    '[data-cc="show-preferencesModal"][aria-haspopup="dialog"]',
  )) {
    button.disabled = false;
  }
  consentUpdates?.addEventListener("message", refreshConsent);
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) refreshConsent();
  });
}
