import { base, expect, test } from "./site-fixture";

test("switching utilities preserves drafts and updates page metadata @subpath", async ({
  page,
}) => {
  await page.goto(`${base}/utilities/number/`);
  const decimal = page.getByLabel("Base 10 (Decimal)", { exact: true });
  await decimal.fill("65");
  await page.getByRole("button", { name: "URL", exact: true }).click();
  await expect(page).toHaveURL(`${base}/utilities/url/`);
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    "href",
    /\/utilities\/url\/$/,
  );
  await page.goBack();
  await expect(decimal).toHaveValue("65");
  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await expect(decimal).toHaveValue("");
  await page.getByRole("button", { name: "Try example" }).click();
  await expect(page.getByLabel("ASCII Text", { exact: true })).toHaveValue(
    /^flag\{.+\}$/,
  );
});

test("invalid inputs explain the error and clear stale conversions", async ({
  page,
}) => {
  const cases = [
    [
      "number",
      "Base 10 (Decimal)",
      "65",
      "65x",
      /digits 0–9/,
      "Base 16 (Hexadecimal)",
      "41",
    ],
    ["base", "Base64", "QQ==", "@@@", /Base64 characters/, "Plaintext", "A"],
    [
      "url",
      "URL Encoded",
      "hello%20world",
      "hello%2",
      /valid percent escapes/,
      "Plaintext",
      "hello world",
    ],
    [
      "morse",
      "Morse Code",
      "...",
      "......",
      /Unknown Morse sequence/,
      "Plaintext",
      "S",
    ],
    [
      "timestamp",
      "Unix (seconds)",
      "0",
      "0junk",
      /whole number/,
      "ISO 8601",
      "1970-01-01T00:00:00.000Z",
    ],
  ] as const;
  for (const [
    tool,
    label,
    valid,
    invalid,
    message,
    outputLabel,
    converted,
  ] of cases) {
    await page.goto(`${base}/utilities/${tool}/`);
    const panel = page.locator(".utility-panel:visible");
    const field = panel.getByLabel(label, { exact: true });
    const output = panel.getByLabel(outputLabel, { exact: true });
    await field.fill(valid);
    await expect(output).toHaveValue(converted);
    await field.fill(invalid);
    await expect(field).toHaveValue(invalid);
    await expect(field).toHaveAttribute("aria-invalid", "true");
    await expect(field).toHaveAccessibleDescription(message);
    await expect(output).toHaveValue("");
    await field.fill(valid);
    await expect(field).not.toHaveAttribute("aria-invalid", "true");
    await expect(output).toHaveValue(converted);
  }
});

test("base conversions match reference vectors and preserve binary bytes", async ({
  page,
}) => {
  await page.goto(`${base}/utilities/base/`);
  const field = (name: string) =>
    page
      .getByRole("region", { name: "Base" })
      .getByLabel(name, { exact: true });
  await field("Plaintext").fill("AB");
  await expect(field("Base45")).toHaveValue("BB8");
  await expect(field("Base85 (ASCII85)")).toHaveValue("5sb");
  await field("Base45").fill("QED8WEX0");
  await expect(field("Plaintext")).toHaveValue("ietf!");
  await field("Plaintext").fill("hello world");
  await expect(field("Base92")).toHaveValue("Fc_$aOTdKnsM*k");
  await field("Base92").fill("Fc_$aOTdKnsM*k");
  await expect(field("Plaintext")).toHaveValue("hello world");
  await field("Base85 (ASCII85)").fill("<~5sb~>");
  await expect(field("Plaintext")).toHaveValue("AB");
  await field("Base64").fill("AP8=");
  await expect(field("Plaintext")).toHaveValue("");
  await expect(field("Base58")).toHaveValue("15Q");
  await expect(
    page.getByText("Binary bytes. Copy an encoded form.", { exact: false }),
  ).toBeVisible();
});
