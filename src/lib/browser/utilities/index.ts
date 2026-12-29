import { type Utility, utilityMetadata, utilityPath } from "../../utilities";
import {
  navigateSection,
  sectionPathname,
  updateSectionMetadata,
} from "../section-navigation";
import { mountActions } from "./actions";
import { mountBase } from "./base";
import { mountJwt } from "./jwt";
import { mountMorse } from "./morse";
import { mountNumber } from "./number";
import { mountRot } from "./rot";
import { mountTimestamp } from "./timestamp";
import { mountUrl } from "./url";
import { mountXor } from "./xor";

const mount = {
  base: mountBase,
  jwt: mountJwt,
  morse: mountMorse,
  number: mountNumber,
  rot: mountRot,
  timestamp: mountTimestamp,
  url: mountUrl,
  xor: mountXor,
};
const utilities = document.querySelector<HTMLElement>("[data-utilities]");
if (utilities) {
  const buttons = [
    ...utilities.querySelectorAll<HTMLButtonElement>("button[data-utility]"),
  ];
  const panels = utilities.querySelectorAll<HTMLElement>(
    "[data-utility-panel]",
  );

  for (const panel of panels) {
    const id = panel.dataset.utilityPanel as Utility;
    mount[id](panel);
    mountActions(panel, id);
  }

  function restore() {
    const path = sectionPathname();
    const matched = buttons.find((button) => button.dataset.path === path);
    const selected = matched ?? buttons[0];
    updateSectionMetadata(
      matched?.dataset.path ?? utilityPath(),
      utilityMetadata(matched?.dataset.utility as Utility | undefined),
    );

    for (const button of buttons) {
      const active = button === selected;
      button.setAttribute("aria-pressed", String(active));
    }
    for (const panel of panels) {
      panel.hidden = panel.id !== selected.getAttribute("aria-controls");
    }
  }

  for (const button of buttons) {
    button.addEventListener("click", () => {
      if (button.dataset.path) navigateSection(button.dataset.path);
      restore();
    });
  }
  window.addEventListener("popstate", restore);
  restore();
  utilities.inert = false;
}
