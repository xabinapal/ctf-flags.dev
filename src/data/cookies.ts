import { PUBLIC_CLOUDFLARE_COOKIE } from "astro:env/client";

export const consentEnabled = import.meta.env.PUBLIC_ENABLE_CONSENT === "true";

const base = import.meta.env.BASE_URL.replace(/\/$/, "");
export const cookiePath = `${base}/`;
// Project pages can also see root cookies, so give each path its own name.
export const consentCookieName = `ctfflags_consent${base.replaceAll("/", "_")}`;

const cloudflareCookie = {
  category: "necessary",
  service: "Cloudflare",
  name: "cf_clearance",
  purpose: "Remember the result of a browser security check",
  duration: "Up to 1 year",
} as const;

/** Inventory shared by the consent dialog and project privacy documentation. */
export const cookieTechnologies = [
  {
    category: "necessary",
    service: "This website",
    name: consentCookieName,
    purpose: "Remember consent preferences",
    duration: "12 months",
  },
  ...(PUBLIC_CLOUDFLARE_COOKIE ? [cloudflareCookie] : []),
  {
    category: "analytics",
    service: "Google Analytics 4",
    name: "_ga, _ga_*",
    purpose: "Measure site usage when enabled",
    duration: "Up to 2 years",
  },
] as const;

export const consentCategories = {
  necessary: { enabled: true, readOnly: true },
  analytics: { enabled: false },
};

function cookieTable(
  category: (typeof cookieTechnologies)[number]["category"],
) {
  return {
    headers: {
      service: "Service",
      name: "Cookie",
      purpose: "Purpose",
      duration: "Duration",
    },
    body: cookieTechnologies
      .filter((item) => item.category === category)
      .map(({ service, name, purpose, duration }) => ({
        service,
        name,
        purpose,
        duration,
      })),
  };
}

export const consentLanguage = {
  default: "en",
  translations: {
    en: {
      consentModal: {
        title: "Optional analytics",
        description:
          "Google Analytics measures how this site is used if you accept. Agree if you don’t mind friendly gremlins watching.",
        acceptAllBtn: "Accept",
        acceptNecessaryBtn: "Decline",
        showPreferencesBtn: "Manage preferences",
      },
      preferencesModal: {
        title: "Cookie preferences",
        acceptAllBtn: "Accept",
        acceptNecessaryBtn: "Decline",
        savePreferencesBtn: "Save preferences",
        closeIconLabel: "Close",
        sections: [
          {
            title: "Your choice",
            description:
              "You can change your preferences using the link in the footer.",
          },
          {
            title: "Necessary",
            description: PUBLIC_CLOUDFLARE_COOKIE
              ? "We remember your choices. Cloudflare may also set a cookie to protect the site from bots."
              : "These remember your consent choice.",
            linkedCategory: "necessary",
            cookieTable: {
              caption: "Necessary cookies",
              ...cookieTable("necessary"),
            },
          },
          {
            title: "Analytics",
            description: "Allow optional analytics to understand site usage.",
            linkedCategory: "analytics",
            cookieTable: {
              caption: "Analytics cookies",
              ...cookieTable("analytics"),
            },
          },
        ],
      },
    },
  },
};
