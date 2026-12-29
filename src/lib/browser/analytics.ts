import { cookiePath } from "../../data/cookies";

declare global {
  interface Window {
    dataLayer?: unknown[];
    gtag?: (...args: unknown[]) => void;
    [key: `ga-disable-${string}`]: boolean | undefined;
  }
}

// Basic Consent Mode: no Google script (or denied-consent pings) before opt-in.
export function createAnalytics(measurementId: string) {
  const configured = /^G-[A-Z0-9]+$/.test(measurementId);
  let started = false;
  if (!configured) return { cookies: [], update: () => false };

  const analyticsWindow = window;
  const dataLayer = analyticsWindow.dataLayer ?? [];
  analyticsWindow.dataLayer = dataLayer;
  const gtag = function (..._args: unknown[]) {
    // biome-ignore lint/complexity/noArguments: Preserve gtag's documented command queue format.
    dataLayer.push(arguments);
  };
  analyticsWindow.gtag = gtag;
  analyticsWindow[`ga-disable-${measurementId}`] = true;
  gtag("consent", "default", {
    analytics_storage: "denied",
    ad_storage: "denied",
    ad_user_data: "denied",
    ad_personalization: "denied",
  });

  return {
    cookies: [
      { name: "_ga", path: cookiePath },
      { name: `_ga_${measurementId.slice(2)}`, path: cookiePath },
    ],
    update(accepted: boolean) {
      analyticsWindow[`ga-disable-${measurementId}`] = !accepted;
      gtag("consent", "update", {
        analytics_storage: accepted ? "granted" : "denied",
        ad_storage: "denied",
        ad_user_data: "denied",
        ad_personalization: "denied",
      });
      if (accepted && !started) {
        started = true;
        gtag("js", new Date());
        gtag("config", measurementId, {
          send_page_view: false,
          cookie_domain: "none",
          cookie_path: cookiePath,
          allow_google_signals: false,
          allow_ad_personalization_signals: false,
          // Do not transmit query strings or URL fragments.
          page_location: `${location.origin}${location.pathname}`,
          page_referrer: "",
        });
        gtag("event", "page_view");
        const script = document.createElement("script");
        script.async = true;
        script.src = `https://www.googletagmanager.com/gtag/js?id=${measurementId}`;
        document.head.append(script);
      }
      // Reload on withdrawal to also unload the tag's already-attached listeners.
      return started && !accepted;
    },
  };
}
