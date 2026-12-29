import Alpine from "alpinejs";

// Mobile Safari can still scroll a page with overflow hidden.
let menuScrollY = 0;
export function lockMenuScroll(open: boolean) {
  const root = document.documentElement;
  if (open) {
    menuScrollY = window.scrollY;
    document.body.style.top = `${-menuScrollY}px`;
    root.classList.add("menu-locked");
  } else {
    root.classList.remove("menu-locked");
    document.body.style.removeProperty("top");
    window.scrollTo({ top: menuScrollY, behavior: "instant" });
  }
}

Alpine.data("mobileNav", () => ({
  sheet: false,
  lockMenuScroll,

  init() {
    this.syncBackgroundInert(this.sheet);
    this.$watch("sheet", (isOpen: boolean) => this.syncBackgroundInert(isOpen));
  },

  syncBackgroundInert(isOpen: boolean) {
    document
      .querySelectorAll<HTMLElement>(
        "#site-shell > :is(main, footer, .skip-link, .page), #site-shell [data-site-shell-background], .sl-skip-link, [data-cookie-consent]",
      )
      .forEach((element) => {
        element.inert = isOpen;
      });
  },

  toggleSheet() {
    if (this.sheet) {
      this.closeSheet();
      return;
    }

    this.lockMenuScroll(true);
    this.sheet = true;
    this.$nextTick(() => {
      this.$refs.sheet.scrollTop = 0;
      const firstLink = [
        ...this.$refs.sheet.querySelectorAll<HTMLElement>("nav a[href]"),
      ].find(
        (element) =>
          !element.closest("details:not([open])") &&
          element.getClientRects().length > 0,
      );
      (firstLink ?? this.$refs.sheet).focus({ preventScroll: true });
    });
  },

  closeForLink(event: MouseEvent) {
    const link = (event.target as Element).closest("a");
    if (!link) return;
    const sameTabNavigation =
      !event.defaultPrevented &&
      event.button === 0 &&
      !event.ctrlKey &&
      !event.metaKey &&
      !event.shiftKey &&
      !event.altKey &&
      (!link.target || link.target.toLowerCase() === "_self") &&
      !link.hasAttribute("download");
    // Let native navigation move focus, including for same-page fragments.
    this.closeSheet(sameTabNavigation ? null : undefined);
  },

  closeSheet(returnFocus?: HTMLElement | null) {
    if (!this.sheet) return;

    this.sheet = false;
    this.lockMenuScroll(false);
    if (returnFocus === null) return;
    this.$nextTick(() => {
      (returnFocus ?? this.$refs.burger).focus({ preventScroll: true });
    });
  },

  closeOnDesktopResize() {
    if (!this.sheet || !window.matchMedia("(min-width: 64rem)").matches) {
      return;
    }

    this.closeSheet(this.$refs.home);
  },

  trapFocus(event: KeyboardEvent) {
    if (!this.sheet) return;

    const focusable = [
      ...this.$el.querySelectorAll<HTMLElement>(
        "a[href], button:not([disabled]), summary, [tabindex]",
      ),
    ].filter(
      (element) =>
        !element.closest("[inert]") &&
        (!element.closest("details:not([open])") ||
          element ===
            element.closest("details:not([open])")?.querySelector("summary")) &&
        element.getClientRects().length > 0 &&
        getComputedStyle(element).visibility !== "hidden" &&
        element.tabIndex >= 0,
    );
    if (!focusable.length) {
      event.preventDefault();
      this.$refs.sheet.focus();
      return;
    }

    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const active = document.activeElement;
    if (event.shiftKey && (active === first || active === this.$refs.sheet)) {
      event.preventDefault();
      last.focus();
    } else if (
      !event.shiftKey &&
      (active === last || active === this.$refs.sheet)
    ) {
      event.preventDefault();
      first.focus();
    }
  },
}));

// Native anchor and focus clearance follows the real header height.
const header = document.querySelector("header");
if (header) {
  const syncHeaderHeight = () => {
    document.documentElement.style.setProperty(
      "--header-h",
      `${header.offsetHeight}px`,
    );
  };
  syncHeaderHeight();
  new ResizeObserver(syncHeaderHeight).observe(header);
}

// Desktop dropdowns. One piece of state — which menu is open — so two panels
// can never show at once; the markup only reports what happens to each item.
Alpine.data("siteNav", () => ({
  /** `data-menu` of the open dropdown; null when all are closed. */
  open: null as string | null,

  /** Pending switch between open menus (see `enter`). */
  switchTimer: 0,

  toggle(menu: string) {
    this.open = this.open === menu ? null : menu;
  },

  /** Keyboard focus opens immediately so the next Tab enters this panel.
   * Pointer switching waits 150ms for intent: crossing another trigger
   * on the way to an open panel must not steal it. */
  enter(item: HTMLElement, immediate = false) {
    const menu = item.dataset.menu ?? null;
    window.clearTimeout(this.switchTimer);
    if (immediate || this.open === null || this.open === menu) {
      this.open = menu;
      return;
    }
    this.switchTimer = window.setTimeout(() => {
      if (item.matches(":hover, :has(:focus-visible)")) {
        this.open = item.dataset.menu ?? null;
      }
    }, 150);
  },

  /** The pointer or focus left a dropdown and the grace has passed (the
   * `.debounce.300ms` modifiers in the markup): close it unless it is back in
   * use — the pointer returned during the grace, or keyboard focus is inside.
   * A mouse click also focuses the trigger without that being keyboard use,
   * hence `:focus-visible` and not `:focus-within`. */
  release(item: HTMLElement) {
    const inUse = item.matches(":hover, :has(:focus-visible)");
    if (this.open === item.dataset.menu && !inUse) this.open = null;
  },

  /** Escape anywhere on the page closes the open dropdown. Keyboard focus
   * inside the closing panel would be dropped, so it moves to the trigger. */
  dismiss() {
    window.clearTimeout(this.switchTimer);
    if (this.open === null) return;
    const item = this.$el.querySelector<HTMLElement>(
      `.nav-item[data-menu="${this.open}"]`,
    );
    if (item?.contains(document.activeElement)) {
      item.querySelector<HTMLElement>(".nav-trigger")?.focus();
    }
    this.open = null;
  },
}));

Alpine.start();
document.documentElement.classList.add("has-nav");
