// A success toast raised as a drawer closes stays on screen: the toast region
// used to live inside the drawer and was removed with it ~180 ms later, so
// "Login saved" / "Saved login deleted" vanished (and journeys failed now and
// then). Checked well after the drawer's close animation.
// @kind:walkthrough
// @feature:help
import { test, expect, open, enrollDevice } from '../fixtures.mjs'

test('@feature:help toasts raised as a drawer closes outlive the drawer', async ({ page, request }) => {
  const name = `toast-${Date.now()}`
  await enrollDevice(request, { name })
  await open(page, '/profile')
  await page.getByRole('button', { name: 'Save a login' }).click()
  const drawer = page.getByRole('dialog', { name: 'Save my own login' })
  await drawer.getByLabel('Device').selectOption({ label: name })
  await drawer.getByLabel('Service').selectOption('ssh')
  await drawer.getByLabel('Username').fill('toast-user')
  await drawer.getByLabel('Password').fill('toast-dummy-pass') // gitleaks:allow (fixture against a throwaway test bundle)
  await drawer.getByRole('button', { name: 'Save login' }).click()
  await expect(drawer).toBeHidden() // the drawer has gone (its close animation is over)
  await expect(page.getByText('Login saved')).toBeVisible()

  const row = page.getByRole('row', { name: new RegExp(name) })
  await row.getByRole('button', { name: 'Edit' }).click()
  const edit = page.getByRole('dialog', { name: new RegExp(`Edit my login · ${name}`) })
  await edit.getByRole('button', { name: 'Delete' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Delete login' }).click()
  await expect(edit).toBeHidden()
  await expect(page.getByText('Saved login deleted')).toBeVisible()
})
