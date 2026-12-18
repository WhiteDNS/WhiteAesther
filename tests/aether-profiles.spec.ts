import { expect, test } from "@playwright/test";

const imported = "aether://192.0.2.3:443?protocol=masque&transport=h2&psiphon=chain&region=DE#Guide";

test("imports, selects, shares, edits and deletes an Aether profile", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Aether profiles", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Aether profiles" });
  await dialog.getByRole("textbox", { name: "HTTPS subscription or aether:// link" }).fill(imported);
  await dialog.getByRole("button", { name: "Import profiles" }).click();
  await dialog.getByRole("button", { name: /^Guide/ }).click();
  await dialog.getByLabel("Psiphon exit country").selectOption("NL");
  await dialog.getByRole("button", { name: "Share profile link" }).click();
  await expect(dialog.getByRole("textbox", { name: "Share profile link" })).toHaveValue(/region=NL/);
  await dialog.getByRole("button", { name: "Profile actions Guide" }).click();
  await dialog.getByRole("button", { name: "Edit profile", exact: true }).click();
  await dialog.getByRole("textbox", { name: "Profile name" }).fill("Edited");
  await dialog.getByRole("button", { name: "Save profile" }).click();
  await dialog.getByRole("button", { name: "Profile actions Edited" }).click();
  await dialog.getByRole("button", { name: "Delete profile", exact: true }).click();
  await dialog.getByRole("region", { name: "Delete profile" }).getByRole("button", { name: "Delete profile" }).click();
  await expect(dialog.getByRole("button", { name: "Profile actions Edited" })).toHaveCount(0);
});

test("copies, hides and restores a subscription entry", async ({ page }) => {
  await page.addInitScript(link => localStorage.setItem("whiteaesther.aetherProfiles", JSON.stringify({
    manual: [], subscription: [link], hidden: [], source: "https://example.test/sub", selected: null,
  })), imported);
  await page.goto("/");
  await page.getByRole("button", { name: "Aether profiles", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Aether profiles" });
  await dialog.getByRole("button", { name: "Profile actions Guide", exact: true }).click();
  await dialog.getByRole("button", { name: "Copy and edit", exact: true }).click();
  await dialog.getByRole("button", { name: "Save profile" }).click();
  await dialog.getByRole("button", { name: "Profile actions Guide", exact: true }).click();
  await dialog.getByRole("button", { name: "Hide profile" }).click();
  await expect(dialog.getByRole("button", { name: "Profile actions Guide", exact: true })).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Profile actions Guide (copy)", exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Restore hidden profiles" }).click();
  await expect(dialog.getByRole("button", { name: "Profile actions Guide", exact: true })).toBeVisible();
});
