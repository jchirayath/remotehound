/**
 * Cursor paging for the shared grid (API-7), kept free of the DOM so it can be tested.
 *
 * The server answers 400 BAD_PAGE_TOKEN when a page_token names no row of the list any more (the
 * row was deleted, or the filters left it out, or it aged out). The rows already shown are then
 * out of step with the list, so "Load more" loads the first page again instead of failing.
 */

/** The error code the server uses for an unknown or expired page_token. */
export const BAD_PAGE_TOKEN = 'BAD_PAGE_TOKEN'

/**
 * Load one page; on BAD_PAGE_TOKEN for a later page, load the first page instead.
 * @param {(q:{pageToken:string, query:object, signal?:AbortSignal}) => Promise<{data?:any[], meta?:any}>} load
 * @param {{pageToken:string, query:object, signal?:AbortSignal}} q
 * @returns {Promise<{data:any[], next:string, restarted:boolean}>} restarted: the rows replace what is shown
 */
export async function loadPage(load, q) {
  try {
    const r = await load(q)
    return { data: r?.data || [], next: r?.meta?.next_page_token || '', restarted: false }
  } catch (err) {
    if (!q.pageToken || err?.code !== BAD_PAGE_TOKEN) throw err
    const r = await load({ ...q, pageToken: '' })
    return { data: r?.data || [], next: r?.meta?.next_page_token || '', restarted: true }
  }
}
