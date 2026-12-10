#!/usr/bin/env node

import "dotenv/config";

import { existsSync, statSync } from "fs";
import { homedir } from "os";
import { join } from "path";
import { pathToFileURL } from "url";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
  type Tool,
  type CallToolResult,
  type CallToolRequest,
} from "@modelcontextprotocol/sdk/types.js";

import type { AxiosError, AxiosRequestConfig } from "axios";

import {
  IFOOD_TRANSPORT,
  MAIN_URL,
  WSLOJA_URL,
  ToolInputError,
  ifoodHttp,
  ifoodPacer,
  redactSecretString,
  redactSecrets,
  safePathSegment,
} from "./security/net.js";
import { bucketFor } from "./security/pacer.js";
import { releaseBrowserOnExit } from "./security/browser-transport.js";
import { EncryptedJsonFile } from "./security/secure-file.js";
import { isExpired, jwtExp, refreshIfoodTokens } from "./ifood-refresh.js";
import { CheckoutGuard, GuardError } from "./checkout/guard.js";
import { approvalSetupFromEnv, describeApproval, startApprovalServer } from "./checkout/approval-server.js";
import { MAX_BRANDS, comparePrices, searchTermsFor } from "./search/compare.js";
import { compactPaymentMethods } from "./payment-methods.js";
import { ALLOWED_ACCOUNT_IDS, isAccountAllowed } from "./http/security.js";
import { browserTransportFromEnv } from "./security/browser-transport.js";
import { browserSessionMessage, readBrowserSession, type IfoodCookieSource } from "./security/browser-session.js";

export { MAIN_URL };

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  method: string;
  pathTemplate: string;
  /** "main" = www.ifood.com.br/site-api, "wsloja" = wsloja.ifood.com.br/ifood-ws-v3 */
  baseUrl: "main" | "wsloja";
  pathParams?: string[];
  queryParams?: string[];
  bodyParams?: string[];
  /** Send args[bodyUnwrap] as the raw request body (unwrapped). Overrides bodyParams. */
  bodyUnwrap?: string;
  requiresAuth: boolean;
  /** Adds access_key / secret_key headers (required for cart & checkout operations). */
  requiresAccessKey?: boolean;
  /** Adds x-ifood-device-payment-secret header (required for checkout). */
  requiresDevicePaymentSecret?: boolean;
  /** Handled inside this server (no iFood HTTP call). */
  local?: boolean;
  /** Changes an existing cart: voids any pending checkout approval for it. */
  mutatesCart?: boolean;
  /** Reshapes iFood's response before it is returned to the client. */
  transform?: (data: unknown, args: Record<string, unknown>) => unknown;
}

export interface TokenProvider {
  getValidToken(): Promise<{
    token: string | null;
    accountId: string;
    deviceId?: string;
    sessionId?: string;
    error?: string;
  }>;
}

/** Per-call context: who is calling and the checkout guard that protects their money. */
export type ToolContext = {
  userKey: string;
  guard?: CheckoutGuard;
};

function getDefaultHeaders(opts: {
  accountId: string;
  deviceId?: string;
  sessionId?: string;
}): Record<string, string> {
  const deviceId = opts.deviceId || process.env.IFOOD_DEVICE_ID || "";
  const sessionId = opts.sessionId || process.env.IFOOD_SESSION_ID || "";
  const accountId = opts.accountId;
  const clientKey =
    process.env.IFOOD_CLIENT_KEY || "41a266ee-51b7-4c37-9e9d-5cd331f280d5";

  return {
    accept: "application/json, text/plain, */*",
    "accept-language": "pt-BR,pt;q=1",
    account_id: accountId,
    app_version: "9.141.4",
    browser: "Mac OS",
    "cache-control": "no-cache, no-store",
    platform: "Desktop",
    "user-agent":
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36",
    "x-client-application-key": clientKey,
    "x-device-model": "Macintosh Brave",
    "x-ifood-device-id": deviceId,
    "x-ifood-session-id": sessionId,
    "x-ifood-user-id": accountId,
  };
}

/* ------------------------- stdio token provider -------------------------- */

/** deviceId/sessionId: only in browser mode (the ids of the Chrome page); older files lack them. */
type StoredPair = { accessToken: string; refreshToken: string; deviceId?: string; sessionId?: string };

/** Where stdio mode keeps refreshed tokens — encrypted, never plaintext. */
const TOKEN_FILE = process.env.IFOOD_TOKEN_FILE || join(homedir(), ".ifood-mcp", "tokens.enc");
/** Plaintext file written by older versions of this server. */
const LEGACY_TOKEN_FILE = join(homedir(), ".ifood-tokens.json");

/**
 * Browser mode: how often a tool call re-reads the login in Chrome even while the
 * saved token is still valid (same as BROWSER_SYNC_MS in http/session-provider.ts).
 * Calls must carry the same token, device and session ids as the page they are
 * sent from, or iFood answers with empty results and rate limits.
 */
const BROWSER_SYNC_MS = 60_000;

const stdioCookieSource = (): IfoodCookieSource | undefined =>
  IFOOD_TRANSPORT === "browser" ? browserTransportFromEnv() : undefined;
let cookieSource: () => IfoodCookieSource | undefined = stdioCookieSource;

/** Tests only: where stdio browser-mode sessions are read from (undefined = direct mode). */
export function setStdioCookieSourceForTests(src: (() => IfoodCookieSource | undefined) | undefined): void {
  cookieSource = src ?? stdioCookieSource;
}

/**
 * Accounts stdio mode accepts from Chrome: ALLOWED_IFOOD_ACCOUNT_IDS when it is
 * set (as in HTTP mode), otherwise only IFOOD_ACCOUNT_ID, the account this server
 * is configured for. Neither set = nobody.
 */
function stdioAccountAllowed(accountId: string): boolean {
  if (ALLOWED_ACCOUNT_IDS.size) return isAccountAllowed(accountId);
  const own = process.env.IFOOD_ACCOUNT_ID;
  return !!own && own.toLowerCase() === accountId.toLowerCase();
}

/**
 * stdio-mode tokens: from env (IFOOD_ACCESS_TOKEN / IFOOD_REFRESH_TOKEN),
 * refreshed automatically. Refreshed pairs are persisted only when
 * IFOOD_TOKEN_ENCRYPTION_KEY is set, and only encrypted (AES-256-GCM, 0600).
 *
 * Browser mode (IFOOD_TRANSPORT=browser) never spends the refresh token, which
 * would log the iFood website out: like HTTP mode, it follows the login the
 * website renews by itself, read from the server's own iFood tab. Only when a
 * tool call needs it, never in the background (touching the idle tab brings
 * up iFood's captchas).
 */
export class EnvTokenProvider implements TokenProvider {
  private pair?: StoredPair;
  private loaded = false;
  private refreshing?: Promise<void>;
  private readonly file?: EncryptedJsonFile<StoredPair>;
  /** Browser mode: one Chrome read at a time, when it was last read, and why it last failed. */
  private syncing?: Promise<void>;
  private lastSync = 0;
  private lastFailure?: string;

  constructor() {
    const key = process.env.IFOOD_TOKEN_ENCRYPTION_KEY;
    if (key) this.file = new EncryptedJsonFile<StoredPair>(TOKEN_FILE, key);
  }

  private async load() {
    if (this.loaded) return;
    this.loaded = true;
    const env: StoredPair = {
      accessToken: process.env.IFOOD_ACCESS_TOKEN || "",
      refreshToken: process.env.IFOOD_REFRESH_TOKEN || "",
    };
    const stored = this.file ? await this.file.read() : null;
    // Prefer whichever access token lives longer (a fresh .env beats an old file).
    this.pair = stored && jwtExp(stored.accessToken) > jwtExp(env.accessToken) ? stored : env;
  }

  async getValidToken(): Promise<{
    token: string | null;
    accountId: string;
    deviceId?: string;
    sessionId?: string;
    error?: string;
  }> {
    await this.load();
    const accountId = process.env.IFOOD_ACCOUNT_ID || "";
    const source = cookieSource();
    if (source) return this.fromChrome(source, accountId);
    if (this.pair && isExpired(this.pair.accessToken) && this.pair.refreshToken) {
      this.refreshing ??= this.refresh().finally(() => (this.refreshing = undefined));
      await this.refreshing;
    }
    const token = this.pair?.accessToken || "";
    if (!token) {
      return { token: null, accountId, error: "Not authenticated. Set IFOOD_ACCESS_TOKEN in the environment." };
    }
    return { token, accountId };
  }

  private async refresh() {
    const next = await refreshIfoodTokens(this.pair!.refreshToken);
    if (!next) return;
    this.pair = next;
    if (this.file) {
      await this.file.write(next).catch((e) => console.error(`[ifood-mcp] could not save tokens: ${(e as Error).message}`));
    }
  }

  private async fromChrome(source: IfoodCookieSource, accountId: string) {
    // Read Chrome when the saved token is unusable, and at most once a minute otherwise.
    if (isExpired(this.pair?.accessToken) || Date.now() - this.lastSync >= BROWSER_SYNC_MS) {
      this.lastSync = Date.now();
      this.syncing ??= this.syncFromChrome(source, accountId).finally(() => (this.syncing = undefined));
      await this.syncing;
    }
    // Couldn't read Chrome: a still-valid saved token keeps working; the reason is kept.
    const p = this.pair;
    if (p?.accessToken && !isExpired(p.accessToken)) {
      return { token: p.accessToken, accountId, deviceId: p.deviceId, sessionId: p.sessionId };
    }
    const why = this.lastFailure ?? "Abra www.ifood.com.br no Chrome do iFood e entre na sua conta.";
    return {
      token: null,
      accountId,
      error: p?.accessToken
        ? `O login do iFood expirou e não consegui renová-lo. ${why}`
        : `Não consegui pegar o login do iFood no Chrome. ${why}`,
    };
  }

  private async syncFromChrome(source: IfoodCookieSource, accountId: string) {
    const r = await readBrowserSession(source, { expectAccount: accountId || undefined, isAllowed: stdioAccountAllowed });
    if (!r.ok) {
      const msg = browserSessionMessage(r);
      if (msg !== this.lastFailure) console.error(`[ifood-mcp] could not read the iFood login from Chrome: ${msg}`);
      this.lastFailure = msg;
      return;
    }
    if (this.lastFailure) console.error("[ifood-mcp] iFood login read from Chrome again");
    this.lastFailure = undefined;
    const s = r.session;
    const prev = this.pair;
    if (prev && s.accessToken === prev.accessToken && s.deviceId === prev.deviceId && s.sessionId === prev.sessionId) return;
    // Chrome's refresh token is deliberately not kept: spending it anywhere would log the website out.
    this.pair = {
      accessToken: s.accessToken,
      refreshToken: prev?.refreshToken ?? "",
      deviceId: s.deviceId || prev?.deviceId,
      sessionId: s.sessionId || prev?.sessionId,
    };
    if (this.file) {
      await this.file.write(this.pair).catch((e) => console.error(`[ifood-mcp] could not save tokens: ${(e as Error).message}`));
    }
  }
}

const defaultProvider = new EnvTokenProvider();

// Body sent on POST /v2/cardstack/search/results — declares which card types the
// client can render. iFood returns empty results if this is missing.
const SEARCH_BODY = {
  "supported-headers": ["OPERATION_HEADER"],
  "supported-cards": [
    "MERCHANT_LIST",
    "CATALOG_ITEM_LIST",
    "CATALOG_ITEM_LIST_V2",
    "CATALOG_ITEM_LIST_V3",
    "FEATURED_MERCHANT_LIST",
    "CATALOG_ITEM_CAROUSEL",
    "CATALOG_ITEM_CAROUSEL_V2",
    "CATALOG_ITEM_CAROUSEL_V3",
    "BIG_BANNER_CAROUSEL",
    "IMAGE_BANNER",
    "MERCHANT_LIST_WITH_ITEMS_CAROUSEL",
    "SMALL_BANNER_CAROUSEL",
    "NEXT_CONTENT",
    "MERCHANT_CAROUSEL",
    "MERCHANT_TILE_CAROUSEL",
    "SIMPLE_MERCHANT_CAROUSEL",
    "INFO_CARD",
    "MERCHANT_LIST_V2",
    "ROUND_IMAGE_CAROUSEL",
    "BANNER_GRID",
    "MEDIUM_IMAGE_BANNER",
    "MEDIUM_BANNER_CAROUSEL",
    "RELATED_SEARCH_CAROUSEL",
    "ADS_BANNER",
  ],
  "supported-actions": [
    "catalog-item",
    "item-details",
    "merchant",
    "page",
    "card-content",
    "last-restaurants",
    "webmiddleware",
    "reorder",
    "search",
    "groceries",
    "groceries-details",
    "home-tab",
  ],
  "supported-filters": [
    "DEFAULT_SORTING",
    "DISTANCE_FILTER",
    "QUICK_FILTER_DELIVERY_FEE",
    "QUICK_FILTER_IFOOD_DELIVERY",
    "QUICK_FILTER_SUPER_RESTAURANT",
    "QUICK_FILTER_ONLINE_VR",
    "QUICK_FILTER_MERCHANT_TYPE",
    "QUICK_FILTER_STORE_TYPE",
    "QUICK_FILTER_TAKEOUT",
    "QUICK_FILTER_TOTAL_PRICE",
    "QUICK_FILTER_DELIVERY_TIME",
    "KEYWORD_TOGGLE",
    "QUICK_FILTER_PROMOTION",
    "SINGLE_SELECT_GRID",
    "SINGLE_SELECT_RADIO",
    "SINGLE_SELECT_WORDCLOUD",
    "MULTI_SELECT_CHECK",
    "SLIDER",
    "TOGGLE",
  ],
  "feed-feature-name": "",
  "faster-overrides": "",
};

// GraphQL query used by ifood_merchant_info — returns full merchant + merchantExtra data
const MERCHANT_INFO_QUERY = `query ($merchantId: String!) { merchant (merchantId: $merchantId, required: true) { available availableForScheduling contextSetup { catalogGroup context regionGroup } currency deliveryFee { originalValue type value } deliveryMethods { catalogGroup deliveredBy id maxTime minTime mode originalValue priority schedule { now shifts { dayOfWeek endTime interval startTime } timeSlots { availableLoad date endDateTime endTime id isAvailable originalPrice price startDateTime startTime } } subtitle title type value state } deliveryTime distance features id mainCategory { code name } minimumOrderValue name paymentCodes preparationTime priceRange resources { fileName type } slug tags takeoutTime userRating } merchantExtra (merchantId: $merchantId, required: false) { address { city country district latitude longitude state streetName streetNumber timezone zipCode } categories { code description friendlyName } companyCode configs { bagItemNoteLength chargeDifferentToppingsMode nationalIdentificationNumberRequired orderNoteLength } deliveryTime description documents { CNPJ { type value } MCC { type value } } enabled features groups { externalId id name type } id locale mainCategory { code description friendlyName } merchantChain { externalId id name } minimumOrderValue minimumOrderValueV2 name phoneIf priceRange resources { fileName type } shifts { dayOfWeek duration start } shortId tags takeoutTime test type userRatingCount } }`;

export const toolDefinitions: McpToolDefinition[] = [
  // ─── Customer ────────────────────────────────────────────────────────────────
  {
    name: "ifood_customer_me",
    description: "Get the authenticated customer's profile (name, email, phone, addresses).",
    inputSchema: { type: "object", properties: {} },
    method: "get",
    pathTemplate: "/v1/customers/me",
    baseUrl: "main",
    requiresAuth: true,
  },

  {
    name: "ifood_addresses",
    description: "List the customer's saved delivery addresses.",
    inputSchema: { type: "object", properties: {} },
    method: "get",
    pathTemplate: "/v1/customers/me/addresses",
    baseUrl: "main",
    requiresAuth: true,
  },
  {
    name: "ifood_contact_methods",
    description: "List the customer's verified contact methods (emails and phone numbers).",
    inputSchema: { type: "object", properties: {} },
    method: "get",
    pathTemplate: "/v1/customers/me/contact-methods",
    baseUrl: "main",
    requiresAuth: true,
  },
  {
    name: "ifood_external_identities",
    description: "List the customer's external identity providers (OTP_EMAIL, OTP_PHONE, GOOGLE, etc.).",
    inputSchema: { type: "object", properties: {} },
    method: "get",
    pathTemplate: "/v1/customers/me/external-identities",
    baseUrl: "main",
    requiresAuth: true,
  },

  // ─── Orders ──────────────────────────────────────────────────────────────────
  {
    name: "ifood_orders_list",
    description: "List the customer's past orders with optional pagination.",
    inputSchema: {
      type: "object",
      properties: {
        page: { type: "number", description: "Page number (default 0)" },
        size: { type: "number", description: "Results per page (default 10, max 50)" },
      },
    },
    method: "get",
    pathTemplate: "/v4/customers/me/orders",
    baseUrl: "main",
    queryParams: ["page", "size"],
    requiresAuth: true,
  },
  {
    name: "ifood_active_orders",
    description:
      "List orders that are still in progress (status ONGOING) — use this to track a recent order. Then call ifood_order_detail for the full status history.",
    inputSchema: {
      type: "object",
      properties: {
        page: { type: "number", description: "Page number (default 0)" },
        size: { type: "number", description: "Results per page (default 10)" },
      },
    },
    method: "get",
    pathTemplate: "/v4/customers/me/orders",
    baseUrl: "main",
    queryParams: ["page", "size", "status"],
    requiresAuth: true,
  },
  {
    name: "ifood_order_detail",
    description: "Get full details of a single order (items, totals, payment, delivery, status history).",
    inputSchema: {
      type: "object",
      properties: {
        orderId: { type: "string", description: "Order UUID" },
      },
      required: ["orderId"],
    },
    method: "get",
    pathTemplate: "/v3/customers/me/orders/{orderId}",
    baseUrl: "main",
    pathParams: ["orderId"],
    requiresAuth: true,
  },
  {
    name: "ifood_reorder",
    description: "Get items from a previous order ready for reorder. Returns pre-filled cart data.",
    inputSchema: {
      type: "object",
      properties: {
        orderId: { type: "string", description: "Previous order UUID" },
        lat: { type: "number", description: "Delivery latitude" },
        lon: { type: "number", description: "Delivery longitude" },
      },
      required: ["orderId"],
    },
    method: "get",
    pathTemplate: "/v1/customers/me/orders/{orderId}/reorder",
    baseUrl: "main",
    pathParams: ["orderId"],
    queryParams: ["lat", "lon"],
    requiresAuth: true,
  },

  // ─── Loyalty ─────────────────────────────────────────────────────────────────
  {
    name: "ifood_loyalty_cards",
    description: "List the customer's loyalty cards (iFood Club, stamps, etc.).",
    inputSchema: { type: "object", properties: {} },
    method: "get",
    pathTemplate: "/v1/customers/me/loyalty-cards",
    baseUrl: "main",
    requiresAuth: true,
  },

  // ─── Benefits & Coupons ──────────────────────────────────────────────────────
  {
    name: "ifood_benefits",
    description: "List wallet benefits, coupons and promotions near a location. Optionally filter by merchant.",
    inputSchema: {
      type: "object",
      properties: {
        lat: { type: "number", description: "Delivery latitude" },
        lon: { type: "number", description: "Delivery longitude" },
        distanceInKm: { type: "number", description: "Search radius in km (default 10)" },
        merchantId: { type: "string", description: "Optional: filter coupons for a specific merchant UUID" },
      },
    },
    method: "get",
    pathTemplate: "/v3/customers/me/wallet/benefits",
    baseUrl: "main",
    queryParams: ["lat", "lon", "distanceInKm", "merchantId"],
    requiresAuth: true,
  },

  // ─── Search ──────────────────────────────────────────────────────────────────
  {
    name: "ifood_search",
    description:
      "Search near a delivery location. tab 'merchants' (default) lists stores/restaurants; tab 'items' lists products across all stores (the site's 'Itens' tab — groceries, drinks, dishes). To find the cheapest product, prefer ifood_compare_prices. The 'available' flag on items in search results is unreliable (often false for items in stock): check with ifood_item_detail.",
    inputSchema: {
      type: "object",
      properties: {
        term: { type: "string", description: "Search query, e.g. 'pizza', 'açaí', 'leite condensado'" },
        latitude: { type: "number", description: "Delivery latitude" },
        longitude: { type: "number", description: "Delivery longitude" },
        size: { type: "number", description: "Number of results to return (default 20)" },
        tab: { type: "string", enum: ["merchants", "items"], description: "merchants (default) or items" },
      },
      required: ["term", "latitude", "longitude"],
    },
    method: "post",
    pathTemplate: "/v2/cardstack/search/results",
    baseUrl: "main",
    queryParams: ["term", "latitude", "longitude", "size"],
    bodyUnwrap: "_searchBody",
    requiresAuth: true,
  },
  {
    name: "ifood_compare_prices",
    description:
      "Find the cheapest offers of a product across all stores/markets near a location (e.g. 'leite condensado'). If the generic search doesn't find the product itself, call again with brands (e.g. ['nestle','italac']). Returns a compact list sorted by price (reais) with store, delivery fee, price with delivery, delivery time, price per kg/L and price per comprimido/cápsula (pharmacy). A size in the term (e.g. 'creme de leite 500ml') is matched separately: the search runs without it, items of that size come first (sizeMatch=true) and other sizes are still listed. Names must contain every other word of the term; read the names anyway, since items that merely contain the term (e.g. 'Morango com leite condensado') can still appear. Pass exclude to drop them.",
    inputSchema: {
      type: "object",
      properties: {
        term: { type: "string", description: "Product to look for, e.g. 'leite condensado'" },
        latitude: { type: "number", description: "Delivery latitude (see ifood_addresses)" },
        longitude: { type: "number", description: "Delivery longitude" },
        sortBy: {
          type: "string",
          enum: ["price", "price_with_delivery", "price_per_unit", "price_per_piece"],
          description:
            "price (default), price_with_delivery, price_per_unit (R$/kg or R$/L — groceries) or price_per_piece (R$ per comprimido/cápsula/unidade — pharmacy packs of different sizes)",
        },
        brands: {
          type: "array",
          items: { type: "string" },
          maxItems: MAX_BRANDS,
          description:
            "Also search '<term> <brand>' for each brand (max 5) and merge the results. Use when the generic search doesn't find the product itself, e.g. ['nestle','italac','piracanjuba'].",
        },
        exclude: { type: "array", items: { type: "string" }, description: "Drop items whose name contains any of these words, e.g. ['morango','suspiro']" },
        match: { type: "string", enum: ["all", "any"], description: "all (default): name must contain every word of term; any: no name filter" },
        limit: { type: "number", description: "Max offers to return (default 15, max 100)" },
        size: { type: "number", description: "How many search results to ask iFood for (default 40, max 100)" },
      },
      required: ["term", "latitude", "longitude"],
    },
    method: "post",
    pathTemplate: "/v2/cardstack/search/results",
    baseUrl: "main",
    queryParams: ["term", "latitude", "longitude", "size"],
    bodyUnwrap: "_searchBody",
    requiresAuth: true,
    transform: (data, args) =>
      comparePrices(data, {
        term: String(args.term ?? ""),
        searchedTerms: searchTermsFor(String(args.term ?? ""), args.brands),
        sortBy: args.sortBy as "price" | "price_with_delivery" | "price_per_unit" | "price_per_piece" | undefined,
        exclude: Array.isArray(args.exclude) ? args.exclude.map(String) : undefined,
        match: args.match === "any" ? "any" : "all",
        limit: typeof args.limit === "number" ? args.limit : undefined,
      }),
  },
  {
    name: "ifood_filter_options",
    description: "Get available search filter options (categories, dietary restrictions, price range, etc.).",
    inputSchema: { type: "object", properties: {} },
    method: "get",
    pathTemplate: "/v6/filter-options/IFOOD/BR",
    baseUrl: "main",
    requiresAuth: true,
  },

  // ─── Merchant ────────────────────────────────────────────────────────────────
  {
    name: "ifood_merchant_info",
    description: "Get detailed merchant info: delivery fees, methods, hours, rating, address, menu categories.",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "Merchant UUID" },
        latitude: { type: "number", description: "Delivery latitude (improves fee accuracy)" },
        longitude: { type: "number", description: "Delivery longitude (improves fee accuracy)" },
      },
      required: ["merchantId"],
    },
    method: "post",
    pathTemplate: "/v1/merchant-info/graphql",
    baseUrl: "main",
    queryParams: ["latitude", "longitude"],
    bodyUnwrap: "_graphql",
    requiresAuth: true,
  },
  {
    name: "ifood_item_detail",
    description: "Get a single catalog item's full details (price, description, options, sub-items).",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "Merchant UUID" },
        itemId: { type: "string", description: "Item UUID from the catalog" },
      },
      required: ["merchantId", "itemId"],
    },
    method: "get",
    pathTemplate: "/v1/merchants/restaurant/{merchantId}/items/{itemId}",
    baseUrl: "main",
    pathParams: ["merchantId", "itemId"],
    requiresAuth: true,
  },
  {
    name: "ifood_customer_merchant_items",
    description: "List items the customer has previously ordered at a specific merchant (favorites/history).",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "Merchant UUID" },
      },
      required: ["merchantId"],
    },
    method: "get",
    pathTemplate: "/v1/customers/me/merchants/{merchantId}/items",
    baseUrl: "main",
    pathParams: ["merchantId"],
    requiresAuth: true,
  },
  {
    name: "ifood_reviews",
    description: "List a merchant's customer reviews/ratings, paginated.",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "Merchant UUID (restaurantUuid)" },
        page: { type: "number", description: "Page number (default 1)" },
        pageSize: { type: "number", description: "Page size (default 30)" },
      },
      required: ["merchantId"],
    },
    method: "get",
    pathTemplate: "/v1/review/evaluations",
    baseUrl: "main",
    queryParams: ["filterJson"],
    requiresAuth: true,
  },
  {
    name: "ifood_home",
    description: "Get the localized home feed (carousels, banners, restaurants near you).",
    inputSchema: {
      type: "object",
      properties: {
        latitude: { type: "number", description: "Delivery latitude" },
        longitude: { type: "number", description: "Delivery longitude" },
        alias: {
          type: "string",
          description: "Home variant alias (e.g. HOME_MULTICATEGORY, HOME_FOOD_DELIVERY_V3, HOME_GROCERIES_V3). Default: HOME_MULTICATEGORY",
        },
        size: { type: "number", description: "Number of cards (default 20)" },
      },
      required: ["latitude", "longitude"],
    },
    method: "get",
    pathTemplate: "/v2/bm/home",
    baseUrl: "main",
    queryParams: ["latitude", "longitude", "alias", "size"],
    requiresAuth: true,
  },
  {
    name: "ifood_browse_page",
    description: "Fetch a specific browse page (linked from home feed cards). Returns the page's content layout.",
    inputSchema: {
      type: "object",
      properties: {
        pageId: { type: "string", description: "Page UUID (from home feed card)" },
        latitude: { type: "number", description: "Delivery latitude" },
        longitude: { type: "number", description: "Delivery longitude" },
      },
      required: ["pageId", "latitude", "longitude"],
    },
    method: "get",
    pathTemplate: "/v1/bm/page/{pageId}",
    baseUrl: "main",
    pathParams: ["pageId"],
    queryParams: ["latitude", "longitude"],
    requiresAuth: true,
  },
  {
    name: "ifood_categories",
    description: "List top-level categories available in the location (restaurants, groceries, drugstore, etc.).",
    inputSchema: {
      type: "object",
      properties: {
        latitude: { type: "number", description: "Delivery latitude" },
        longitude: { type: "number", description: "Delivery longitude" },
      },
      required: ["latitude", "longitude"],
    },
    method: "get",
    pathTemplate: "/v2/categories",
    baseUrl: "main",
    queryParams: ["latitude", "longitude"],
    requiresAuth: true,
  },
  {
    name: "ifood_merchant_catalog",
    description: "Get a merchant's full food catalog with items, prices, add-ons and categories.",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "Merchant UUID" },
        latitude: { type: "number", description: "Delivery latitude" },
        longitude: { type: "number", description: "Delivery longitude" },
      },
      required: ["merchantId"],
    },
    method: "get",
    pathTemplate: "/v1/merchants/restaurant/{merchantId}/catalog",
    baseUrl: "main",
    pathParams: ["merchantId"],
    queryParams: ["latitude", "longitude"],
    requiresAuth: true,
  },

  // ─── Payment Methods ─────────────────────────────────────────────────────────
  {
    name: "ifood_payment_methods",
    description:
      "List the customer's wallet payment methods (saved cards, wallets, vouchers…), compacted to id, name, method, type and brand. Use `filter` to narrow it (e.g. 'credit', 'visa'). For PIX, use ifood_merchant_payment_methods with filter 'pix': PIX is offered per store.",
    inputSchema: {
      type: "object",
      properties: {
        filter: { type: "string", description: "Only methods whose method, brand or name contains this (case-insensitive), e.g. 'pix', 'credit', 'visa'" },
      },
    },
    method: "get",
    pathTemplate: "/v1/payments/br/wallet/payment-methods",
    baseUrl: "main",
    requiresAuth: true,
    transform: (data, args) => compactPaymentMethods(data, args.filter),
  },
  {
    name: "ifood_merchant_payment_methods",
    description:
      "List payment methods accepted by a specific merchant (PIX included when the store accepts it), compacted to id, name, method, type and brand. Use `filter` (e.g. 'pix') to get just that one, then pass its id to ifood_cart_set_payment_method.",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "Merchant UUID" },
        filter: { type: "string", description: "Only methods whose method, brand or name contains this (case-insensitive), e.g. 'pix', 'credit'" },
        tags: {
          type: "string",
          description: "iFood tag sent to the API, e.g. 'delivered_by_ifood' (default). Not a payment filter: use `filter` for that.",
        },
      },
      required: ["merchantId"],
    },
    method: "get",
    pathTemplate: "/v1/merchants/{merchantId}/payment-methods",
    baseUrl: "main",
    pathParams: ["merchantId"],
    queryParams: ["tags"],
    requiresAuth: true,
    transform: (data, args) => compactPaymentMethods(data, args.filter),
  },

  // ─── Cart ────────────────────────────────────────────────────────────────────
  {
    name: "ifood_cart_create",
    description:
      "Create a new cart with items for a merchant. Returns the cartId and full cart response used in subsequent cart operations.",
    inputSchema: {
      type: "object",
      properties: {
        merchant: {
          type: "object",
          description: "Merchant info",
          properties: {
            id: { type: "string", description: "Merchant UUID" },
            name: { type: "string" },
          },
          required: ["id"],
        },
        address: {
          type: "object",
          description: "Delivery address",
          properties: {
            id: { type: "string", description: "Address UUID from customer profile" },
            coordinates: {
              type: "object",
              properties: {
                latitude: { type: "number" },
                longitude: { type: "number" },
              },
            },
            streetName: { type: "string" },
            streetNumber: { type: "string" },
            neighborhood: { type: "string" },
            complement: { type: "string" },
            state: { type: "string" },
            city: { type: "string" },
            zipCode: { type: "string" },
          },
        },
        items: {
          type: "array",
          description: "Items to add to the cart",
          items: {
            type: "object",
            properties: {
              id: { type: "string", description: "Item UUID from catalog" },
              quantity: { type: "number" },
              observation: { type: "string", description: "Special instructions" },
              subItems: {
                type: "array",
                description: "Add-ons or options",
                items: { type: "object" },
              },
            },
            required: ["id", "quantity"],
          },
        },
        delivery: {
          type: "object",
          description: "Delivery method",
          properties: {
            id: {
              type: "string",
              enum: ["DEFAULT", "PRIORITY", "TAKEOUT"],
              description: "Delivery method ID",
            },
            now: { type: "boolean", description: "Deliver ASAP (default true)" },
            deliveryBy: { type: "string", description: "Provider, e.g. IFOOD" },
          },
        },
        account: {
          type: "object",
          description: "Customer account info",
          properties: {
            id: { type: "string", description: "Account UUID" },
            name: { type: "string" },
            email: { type: "string" },
            phone: {
              type: "object",
              properties: {
                countryCode: { type: "number" },
                areaCode: { type: "number" },
                number: { type: "string" },
              },
            },
          },
        },
      },
      required: ["merchant", "items"],
    },
    method: "post",
    pathTemplate: "/v1/carts",
    baseUrl: "main",
    bodyUnwrap: "_cartBody",
    requiresAuth: true,
    requiresAccessKey: true,
  },
  {
    name: "ifood_cart_set_delivery_method",
    description: "Set the delivery method on an existing cart (DEFAULT = standard, PRIORITY = express, TAKEOUT = pickup).",
    inputSchema: {
      type: "object",
      properties: {
        cartId: { type: "string", description: "Cart UUID returned by ifood_cart_create" },
        id: {
          type: "string",
          enum: ["DEFAULT", "PRIORITY", "TAKEOUT"],
          description: "Delivery method ID",
        },
        now: { type: "boolean", description: "Deliver now (default true)" },
        deliveryBy: { type: "string", description: "Provider (default IFOOD)" },
      },
      required: ["cartId", "id"],
    },
    method: "put",
    pathTemplate: "/v1/carts/{cartId}/deliveryMethod",
    baseUrl: "main",
    pathParams: ["cartId"],
    bodyParams: ["id", "now", "deliveryBy"],
    requiresAuth: true,
    requiresAccessKey: true,
    mutatesCart: true,
  },
  {
    name: "ifood_cart_set_payment_method",
    description:
      "Set the payment method on an existing cart. Pass the id(s) from ifood_merchant_payment_methods (e.g. the one with method 'PIX') or ifood_payment_methods. Sent like the iFood website does: PUT /v2/carts/{cartId}/paymentMethod with [{ id }].",
    inputSchema: {
      type: "object",
      properties: {
        cartId: { type: "string", description: "Cart UUID" },
        paymentMethods: {
          type: "array",
          description: "Array of payment method UUIDs",
          items: { type: "string" },
        },
      },
      required: ["cartId", "paymentMethods"],
    },
    method: "put",
    pathTemplate: "/v2/carts/{cartId}/paymentMethod",
    baseUrl: "main",
    pathParams: ["cartId"],
    bodyUnwrap: "_paymentMethods",
    requiresAuth: true,
    requiresAccessKey: true,
    mutatesCart: true,
  },

  // ─── Checkout (human approval required) ─────────────────────────────────────
  {
    name: "ifood_checkout_request_approval",
    description:
      "Step 1 of paying: ask the human to approve an order. The server checks that the iFood cart contains exactly expectedItems and that the cart total and payment amount equal expectedTotal, then returns an approvalUrl. Send that link to the user and tell them the total. They approve on that page (Face ID / passkey; the PIN only until a passkey is registered) and, when the server has a Telegram approval bot, also with its buttons there. Follow the nextSteps returned: they say which applies. Never ask for a PIN or accept one in chat. You can NOT approve it yourself. Then poll ifood_checkout_status and, once status is 'approved', call ifood_checkout. Any cart change after this call voids the approval.",
    inputSchema: {
      type: "object",
      properties: {
        cartId: { type: "string", description: "Cart UUID from ifood_cart_create" },
        expectedItems: {
          type: "array",
          description: "Exactly what the user asked for: catalog item id, quantity and a human-readable name.",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              quantity: { type: "number" },
              name: { type: "string" },
            },
            required: ["id", "quantity"],
          },
        },
        expectedTotal: {
          type: "number",
          description: "Exact total to be charged, in reais (e.g. 45.90), including delivery fee.",
        },
        checkoutPayload: {
          type: "object",
          description:
            "Checkout payload: { paymentSources: { sources, contextInfo }, signature, cartRequest? }. Omit cartRequest to let the server attach the latest iFood cart response.",
        },
      },
      required: ["cartId", "expectedItems", "expectedTotal", "checkoutPayload"],
    },
    method: "local",
    pathTemplate: "",
    baseUrl: "main",
    requiresAuth: true,
    local: true,
  },
  {
    name: "ifood_checkout_status",
    description:
      "Check whether the user has approved a checkout (pending / approved / rejected / expired / invalidated / used / succeeded / failed).",
    inputSchema: {
      type: "object",
      properties: { approvalId: { type: "string", description: "From ifood_checkout_request_approval" } },
      required: ["approvalId"],
    },
    method: "local",
    pathTemplate: "",
    baseUrl: "main",
    requiresAuth: true,
    local: true,
  },
  {
    name: "ifood_checkout",
    description:
      "Step 2 of paying: place the order the user approved. Takes only the approvalId — the server sends exactly the payload the user approved, once. If this fails, check ifood_active_orders before asking for a new approval (the order may have gone through).",
    inputSchema: {
      type: "object",
      properties: {
        approvalId: { type: "string", description: "Approved id from ifood_checkout_request_approval" },
      },
      required: ["approvalId"],
    },
    method: "post",
    pathTemplate: "/v1/carts/{cartId}/checkout",
    baseUrl: "wsloja",
    pathParams: ["cartId"],
    bodyUnwrap: "checkoutPayload",
    requiresAuth: true,
    requiresAccessKey: true,
    requiresDevicePaymentSecret: true,
  },
];

const toolMap = new Map(toolDefinitions.map((t) => [t.name, t]));

function buildPath(template: string, args: Record<string, unknown>): string {
  // Every {param} must be present and a safe single path segment (no "../", "/", "?" …).
  return template.replace(/\{([^}]+)\}/g, (_m, key: string) => safePathSegment(key, args[key]));
}

function buildQuery(
  def: McpToolDefinition,
  args: Record<string, unknown>
): Record<string, string> {
  const params: Record<string, string> = {};
  for (const key of def.queryParams || []) {
    const val = args[key];
    if (val !== undefined && val !== null && val !== "") {
      params[key] = String(val);
    }
  }
  // Inject static query params per tool
  if (def.name === "ifood_search") {
    params.alias = args.tab === "items" ? "SEARCH_RESULTS_ITEM_TAB_GLOBAL" : "SEARCH_RESULTS_MERCHANT_TAB_GLOBAL";
    params.channel = "IFOOD";
    if (!params.size) params.size = "20";
  }
  if (def.name === "ifood_compare_prices") {
    params.alias = "SEARCH_RESULTS_ITEM_TAB_GLOBAL";
    params.channel = "IFOOD";
    const n = Number(params.size);
    params.size = String(Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), 100) : 40);
  }
  if (def.name === "ifood_merchant_info") {
    params.channel = "IFOOD";
  }
  if (def.name === "ifood_home") {
    params.channel = "IFOOD";
    if (!params.alias) params.alias = "HOME_MULTICATEGORY";
    if (!params.size) params.size = "20";
  }
  if (def.name === "ifood_browse_page" || def.name === "ifood_categories") {
    params.channel = "IFOOD";
  }
  if (def.name === "ifood_active_orders") {
    params.status = "ONGOING";
  }
  if (def.name === "ifood_reviews") {
    const filter = {
      restaurantUuid: String(args.merchantId ?? ""),
      page: Number(args.page ?? 1),
      pageSize: Number(args.pageSize ?? 30),
      visible: true,
    };
    params.filterJson = JSON.stringify(filter);
  }
  return params;
}

function buildBody(
  def: McpToolDefinition,
  args: Record<string, unknown>
): Record<string, unknown> | undefined {
  if (!def.bodyParams || def.bodyParams.length === 0) return undefined;
  const body: Record<string, unknown> = {};
  for (const key of def.bodyParams) {
    const val = args[key];
    if (val !== undefined) {
      body[key] = val;
    }
  }
  return Object.keys(body).length > 0 ? body : undefined;
}

function textResult(text: string, isError = false): CallToolResult {
  return { content: [{ type: "text", text }], ...(isError ? { isError: true } : {}) };
}

function jsonResult(value: unknown): CallToolResult {
  return textResult(JSON.stringify(value, null, 2));
}

/** Tools implemented by this server itself (checkout approval bookkeeping). */
function executeLocalTool(
  def: McpToolDefinition,
  args: Record<string, unknown>,
  ctx: ToolContext | undefined
): CallToolResult {
  const guard = ctx?.guard;
  if (!guard || !ctx) return textResult("Checkout approval is not available in this server.", true);
  try {
    if (def.name === "ifood_checkout_request_approval") {
      const a = guard.requestApproval(ctx.userKey, {
        cartId: args.cartId,
        checkoutPayload: args.checkoutPayload,
        expectedItems: args.expectedItems,
        expectedTotal: args.expectedTotal,
      });
      return jsonResult({
        ...guard.publicView(a),
        warnings: a.summary.warnings,
        nextSteps:
          [
            guard.pinApprovalAllowed
              ? "Envie o approvalUrl ao usuário com o total e a lista de itens. Ele aprova nessa página com o PIN (ou Face ID, se já cadastrou). Nunca peça o PIN no chat."
              : "Envie o approvalUrl ao usuário com o total e a lista de itens. Ele aprova nessa página com Face ID. Não fale em PIN: neste servidor o PIN não aprova compras.",
            ...guard.approvalHints,
            "Depois consulte ifood_checkout_status e, quando estiver 'approved', chame ifood_checkout com o approvalId. Não altere o carrinho até lá.",
          ].join(" "),
      });
    }
    if (def.name === "ifood_checkout_status") {
      const id = typeof args.approvalId === "string" ? args.approvalId : "";
      const a = guard.getForUser(ctx.userKey, id);
      if (!a) return textResult("Approval not found.", true);
      return jsonResult(guard.publicView(a));
    }
  } catch (e) {
    if (e instanceof GuardError) return textResult(e.message, true);
    throw e;
  }
  return textResult(`Unknown local tool: ${def.name}`, true);
}

export async function executeTool(
  def: McpToolDefinition,
  args: Record<string, unknown>,
  tokenProvider: TokenProvider = defaultProvider,
  ctx?: ToolContext
): Promise<CallToolResult> {
  if (def.local) return executeLocalTool(def, args, ctx);

  // Checkout: only ever with an approval the human granted; payload comes from the server.
  let approvalId: string | undefined;
  if (def.name === "ifood_checkout") {
    if (!ctx?.guard) return textResult("Checkout is disabled: no approval guard configured.", true);
    try {
      const { cartId, payload, approval } = ctx.guard.consume(ctx.userKey, args.approvalId);
      approvalId = approval.id;
      args = { cartId, checkoutPayload: payload };
    } catch (e) {
      if (e instanceof GuardError) return textResult(e.message, true);
      throw e;
    }
  }

  let url: string;
  try {
    const baseUrl = def.baseUrl === "wsloja" ? WSLOJA_URL : MAIN_URL;
    url = `${baseUrl}${buildPath(def.pathTemplate, args)}`;
  } catch (e) {
    if (e instanceof ToolInputError) {
      if (approvalId) ctx?.guard?.markResult(approvalId, false, e.message);
      return textResult(e.message, true);
    }
    throw e;
  }
  const query = buildQuery(def, args);
  const body = buildBody(def, args);

  const { token, accountId, deviceId, sessionId, error } = await tokenProvider.getValidToken();
  if (def.requiresAuth && !token) {
    if (approvalId) ctx?.guard?.markResult(approvalId, false, "not authenticated");
    return textResult(error ?? "Not authenticated.", true);
  }

  // A cart change voids any approval for that cart — before we even try it.
  if (def.mutatesCart && ctx?.guard && typeof args.cartId === "string") {
    ctx.guard.cartWillChange(ctx.userKey, args.cartId);
  }

  const headers: Record<string, string> = {
    ...getDefaultHeaders({ accountId, deviceId, sessionId }),
    "content-type": "application/json",
  };

  if (def.requiresAuth && token) {
    headers["authorization"] = `Bearer ${token}`;
  }

  if (def.requiresAccessKey) {
    const accessKey = process.env.IFOOD_ACCESS_KEY || "";
    const secretKey = process.env.IFOOD_SECRET_KEY || "";
    if (accessKey) headers["access_key"] = accessKey;
    if (secretKey) headers["secret_key"] = secretKey;
  }

  if (def.requiresDevicePaymentSecret) {
    const secret = process.env.IFOOD_DEVICE_PAYMENT_SECRET || "";
    if (secret) headers["x-ifood-device-payment-secret"] = secret;
    headers["x-ifood-customer-id"] = accountId;
  }

  // Per-tool extra headers
  if (def.name === "ifood_search" || def.name === "ifood_compare_prices") {
    headers["country"] = "BR";
    headers["origin"] = "https://www.ifood.com.br";
    headers["referer"] = `https://www.ifood.com.br/busca?q=${encodeURIComponent(String(args.term ?? ""))}`;
  }

  const config: AxiosRequestConfig = { method: def.method, url, headers };

  if (Object.keys(query).length > 0) config.params = query;

  if (["post", "put", "patch"].includes(def.method.toLowerCase())) {
    if (def.bodyUnwrap === "_graphql") {
      // Build GraphQL payload for ifood_merchant_info
      config.data = {
        query: MERCHANT_INFO_QUERY,
        variables: { merchantId: args.merchantId },
      };
    } else if (def.bodyUnwrap === "_searchBody") {
      config.data = SEARCH_BODY;
    } else if (def.bodyUnwrap === "_cartBody") {
      // Assemble cart body from individual top-level args
      const cartBody: Record<string, unknown> = {};
      if (args.merchant) cartBody.merchant = args.merchant;
      if (args.address) cartBody.address = args.address;
      if (args.items) cartBody.items = args.items;
      if (args.delivery) cartBody.delivery = args.delivery;
      if (args.account) cartBody.account = args.account;
      config.data = cartBody;
    } else if (def.bodyUnwrap === "_paymentMethods") {
      // The website sends [{ "id": "<payment method id>" }]; plain id strings get a 400.
      const list = Array.isArray(args.paymentMethods) ? args.paymentMethods : [];
      const ids = list
        .map((v) => (typeof v === "string" ? v : v && typeof v === "object" ? (v as { id?: unknown }).id : undefined))
        .filter((v): v is string => typeof v === "string" && /^[\w-]{8,64}$/.test(v));
      if (!ids.length || ids.length !== list.length) {
        return textResult("paymentMethods must be a non-empty list of payment method ids (from ifood_merchant_payment_methods).", true);
      }
      config.data = ids.map((id) => ({ id }));
    } else if (def.bodyUnwrap) {
      const raw = args[def.bodyUnwrap];
      if (raw !== undefined) config.data = raw;
    } else if (body) {
      config.data = body;
    }
  }

  try {
    const res = await ifoodHttp.request(config);
    let data: unknown = res.data;

    // Price comparison with brands: one extra search per "<term> <brand>", merged.
    if (def.name === "ifood_compare_prices") {
      const extraTerms = searchTermsFor(String(args.term ?? ""), args.brands).slice(1);
      if (extraTerms.length) {
        const pages: unknown[] = [res.data];
        for (const t of extraTerms) {
          try {
            const r = await ifoodHttp.request({
              ...config,
              params: { ...config.params, term: t },
              headers: { ...headers, referer: `https://www.ifood.com.br/busca?q=${encodeURIComponent(t)}` },
            });
            pages.push(r.data);
          } catch (e) {
            // One brand failing shouldn't sink the whole comparison, but after a
            // rate limit (or a full queue) more searches would only make it worse.
            const ax = e as AxiosError;
            if (ax.response?.status === 429 || ax.code === "ERR_RATE_LIMITED") break;
          }
        }
        data = pages;
      }
    }

    if (ctx?.guard) {
      if (def.name === "ifood_cart_create") ctx.guard.recordCartCreate(ctx.userKey, args, res.data);
      else if (def.mutatesCart && typeof args.cartId === "string") {
        ctx.guard.recordCartUpdate(ctx.userKey, args.cartId, res.data);
      }
      if (approvalId) ctx.guard.markResult(approvalId, true, `HTTP ${res.status}`);
    }

    const out = def.transform ? def.transform(data, args) : data;
    if (def.name === "ifood_compare_prices" && out && typeof out === "object") {
      const o = out as { searchedTerms?: unknown[]; totalFound?: number; matched?: number };
      console.error(`[ifood-mcp] compare_prices: ${o.searchedTerms?.length ?? 1} search(es), iFood returned ${o.totalFound} items, ${o.matched} matched the name`);
    }
    return textResult(JSON.stringify(redactSecrets(out), null, 2));
  } catch (err) {
    const axErr = err as AxiosError<{
      message?: string;
      error?: string;
      description?: string;
    }>;
    const status = axErr.response?.status;
    const data = axErr.response?.data;
    const rawMsg =
      (typeof data?.message === "string" && data.message) ||
      (typeof data?.error === "string" && data.error) ||
      (typeof data?.description === "string" && data.description) ||
      axErr.message ||
      "Unknown error";
    const msg = redactSecretString(String(rawMsg)).slice(0, 500);

    if (approvalId) {
      ctx?.guard?.markResult(approvalId, false, `HTTP ${status ?? "network"}: ${msg}`);
    }
    const notSent = axErr.code === "ERR_RATE_LIMITED"; // our queue refused it before sending
    const checkoutHint = !approvalId
      ? ""
      : notSent
        ? " The order was NOT sent to iFood."
        : " The order MAY still have been placed — check ifood_active_orders before requesting a new approval.";

    if (status === 401) {
      return textResult(
        "Authentication failed (401). The iFood token has expired — re-authenticate via the login page or update IFOOD_ACCESS_TOKEN." +
          checkoutHint,
        true
      );
    }

    console.error(`[ifood-mcp] FAIL tool=${def.name} ${def.method.toUpperCase()} ${def.pathTemplate} status=${status ?? "network"}`);
    // In Chrome mode a 403 is almost always iFood's bot check waiting for a human
    // (captcha / "press and hold") in the iFood tab, not a token problem.
    const captchaHint =
      status === 403 && IFOOD_TRANSPORT === "browser"
        ? " The iFood website is probably showing a captcha (\"confirm you are human\" / \"press and hold\") in the iFood tab of the user's Chrome on the server PC. Ask the user to solve it there, then retry once. Retrying before that will not help."
        : "";
    const left = Math.ceil(ifoodPacer.cooldownLeftMs(bucketFor(String(config.url ?? ""))) / 1000);
    const rateHint =
      status === 429
        ? ` iFood is rate-limiting this server ("too many requests"). Wait${left ? ` about ${left}s` : " a little"} before the next call, then search one term at a time, never in parallel, and reuse results you already have instead of searching again.`
        : "";
    return textResult(`API Error (${status ?? "unknown"}): ${msg}${captchaHint}${rateHint}${checkoutHint}`, true);
  }
}

/** Ask iFood who owns a token. Used to verify pasted tokens before trusting them. */
/** Checks a token against iFood; tells a Cloudflare bot-challenge apart from a rejected token. */
export async function checkCustomerMe(
  token: string,
  ids: { accountId: string; deviceId: string; sessionId: string }
): Promise<{ ok: boolean; status?: number; cloudflare?: boolean }> {
  try {
    const res = await ifoodHttp.get(`${MAIN_URL}/v1/customers/me`, {
      headers: { ...getDefaultHeaders(ids), authorization: `Bearer ${token}` },
    });
    return { ok: res.status === 200, status: res.status };
  } catch (err) {
    const r = (err as AxiosError).response;
    const body = typeof r?.data === "string" ? r.data : "";
    const cloudflare = /Just a moment|challenge-platform|cf-chl/i.test(body) || r?.headers?.["cf-mitigated"] === "challenge";
    console.error(`[ifood-mcp] customers/me check failed: status=${r?.status ?? "network"}${cloudflare ? " (Cloudflare challenge)" : ""}`);
    return { ok: false, status: r?.status, cloudflare };
  }
}

export async function fetchCustomerMe(
  token: string,
  ids: { accountId: string; deviceId: string; sessionId: string }
): Promise<boolean> {
  return (await checkCustomerMe(token, ids)).ok;
}

/* --------------------------------- stdio --------------------------------- */

let stdioGuard: CheckoutGuard | undefined;

const mcpServer = new McpServer(
  { name: "@aol/ifood-mcp", version: "1.1.0" },
  { capabilities: { tools: {} } }
);

const server = mcpServer.server;

server.setRequestHandler(ListToolsRequestSchema, async () => {
  const tools: Tool[] = toolDefinitions.map((def) => ({
    name: def.name,
    description: def.description,
    inputSchema: { type: "object" as const, ...def.inputSchema },
  }));
  return { tools };
});

server.setRequestHandler(
  CallToolRequestSchema,
  async (request: CallToolRequest) => {
    const { name, arguments: args } = request.params;
    const def = toolMap.get(name);
    if (!def) {
      return textResult(`Unknown tool: ${name}`, true);
    }
    const safeArgs = (args as Record<string, unknown>) || {};
    console.error(`[ifood-mcp] tools/call name=${name}`);
    return executeTool(def, safeArgs, defaultProvider, { userKey: "local", guard: stdioGuard });
  }
);

function warnAboutPlaintextSecrets() {
  if (existsSync(LEGACY_TOKEN_FILE)) {
    console.error(
      `[ifood-mcp] WARNING: ${LEGACY_TOKEN_FILE} holds an iFood token in PLAINTEXT (written by an older version). Delete it.`
    );
  }
  try {
    const st = statSync(".env");
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      console.error("[ifood-mcp] WARNING: .env is readable by other users. Run: chmod 600 .env");
    }
  } catch {
    // no .env here
  }
}

export async function main() {
  warnAboutPlaintextSecrets();
  const approval = approvalSetupFromEnv(`http://127.0.0.1:${Number(process.env.APPROVAL_PORT ?? 3939)}`);
  stdioGuard = approval.guard;
  console.error(`[ifood-mcp] checkout: ${describeApproval(approval)}`);
  if (stdioGuard.enabled) startApprovalServer(approval).unref(); // the stdio transport owns the process lifetime
  approval.telegram?.start();
  setInterval(() => stdioGuard?.sweep(), 5 * 60_000).unref();

  const transport = new StdioServerTransport();
  await mcpServer.connect(transport);
  // The client ends stdio servers by closing stdin or killing them: let go of the iFood tab then.
  releaseBrowserOnExit();
}

const isEntrypoint = (() => {
  try {
    const entry = process.argv[1];
    if (!entry) return false;
    return import.meta.url === pathToFileURL(entry).href;
  } catch {
    return false;
  }
})();

if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
