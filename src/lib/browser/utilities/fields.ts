export type Field = HTMLInputElement | HTMLTextAreaElement;

export interface Format<T> {
  normalize?: (value: string) => string;
  decode: (value: string) => T;
  encode: (value: T) => string;
}

export function utilityField(panel: HTMLElement, id: string) {
  const field = panel.querySelector<Field>(`#${id}`);
  if (!field) throw new Error(`Missing utility field: ${id}`);
  return field;
}

export function fieldMessage(field: Field, message = "") {
  const hint = document.getElementById(`${field.id}-message`);
  if (hint) hint.textContent = message;
}

export function fieldError(field: Field, message = "") {
  if (message) field.setAttribute("aria-invalid", "true");
  else field.removeAttribute("aria-invalid");
  fieldMessage(field, message);
}

export function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "Conversion failed.";
}

/** Synchronize editable representations without replacing the active input. */
export function mountConversions<T>(
  panel: HTMLElement,
  formats: Record<string, Format<T>>,
) {
  const fields = Object.entries(formats).map(([id, format]) => ({
    field: utilityField(panel, id),
    ...format,
  }));
  let active = fields[0];

  function update(preferredId?: string) {
    if (preferredId)
      active = fields.find(({ field }) => field.id === preferredId) ?? active;
    for (const { field } of fields) fieldError(field);
    try {
      const input = active.field.value;
      const value = active.normalize?.(input) ?? input;
      const decoded = value === "" ? null : active.decode(value);
      const outputs = fields.map((format) =>
        format === active || decoded === null ? "" : format.encode(decoded),
      );
      fields.forEach((format, index) => {
        if (format !== active) format.field.value = outputs[index];
      });
    } catch (error) {
      for (const { field } of fields) {
        if (field !== active.field) field.value = "";
      }
      fieldError(active.field, errorMessage(error));
    }
  }

  for (const format of fields) {
    format.field.addEventListener("input", () => {
      active = format;
      update();
    });
  }
  return update;
}
