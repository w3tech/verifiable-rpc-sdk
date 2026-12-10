// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Binary HTTP (RFC 9292) encoding of inner requests and decoding of inner responses.

import { BHttpDecoder, BHttpEncoder, decodeVli, vliEncodedLength } from "bhttp-ts";

import { InvalidInnerRequest, MalformedConfidentialResponse } from "./errors";

export interface InnerRequest {
  method: string;
  /**
   * Origin-form target. The query is sent as the URL serializer writes it: `'` becomes
   * `%27` and an empty query (`/x?`) is dropped.
   */
  path: string;
  contentType?: string;
  accept?: string;
  body?: Uint8Array;
}

export interface InnerResponse {
  status: number;
  contentType?: string;
  body: Uint8Array;
}

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const FORBIDDEN_METHODS = new Set(["CONNECT", "TRACE", "TRACK"]);
// Fetch uppercases the first six in any case; undici warns on a lowercase `patch`.
const UPPERCASE_ONLY_METHODS = new Set([
  "DELETE",
  "GET",
  "HEAD",
  "OPTIONS",
  "POST",
  "PUT",
  "PATCH",
]);
// Visible ASCII except `"`, `#`, `<` and `>`.
const QUERY = /^[!$-;=?-~]*$/;
const FIELD_VALUE = /^[\t\x20-\x7e]+$/;
const MAX_PATH_LENGTH = 65534;
const MAX_HEADER_SECTION = 65536;

function validMethod(method: string): boolean {
  if (!TOKEN.test(method)) return false;
  const upper = method.toUpperCase();
  if (FORBIDDEN_METHODS.has(upper)) return false;
  return !UPPERCASE_ONLY_METHODS.has(upper) || method === upper;
}

function validPath(path: string): boolean {
  if (
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.includes("#") ||
    path.length > MAX_PATH_LENGTH
  ) {
    return false;
  }
  const queryStart = path.indexOf("?");
  const pathname = queryStart === -1 ? path : path.slice(0, queryStart);
  if (queryStart !== -1 && !QUERY.test(path.slice(queryStart + 1))) return false;
  try {
    const url = new URL(`https://localhost${path}`);
    return (
      url.host === "localhost" &&
      url.pathname === pathname &&
      url.pathname.length + url.search.length <= MAX_PATH_LENGTH
    );
  } catch {
    return false;
  }
}

function validFieldValue(value: string): boolean {
  return FIELD_VALUE.test(value) && value.trim() === value;
}

function fieldSize(name: string, value: string): number {
  return (
    vliEncodedLength(name.length) + name.length + vliEncodedLength(value.length) + value.length
  );
}

export async function encodeInnerRequest(request: InnerRequest): Promise<Uint8Array> {
  if (!validMethod(request.method)) throw new InvalidInnerRequest("method");
  if (request.body !== undefined && (request.method === "GET" || request.method === "HEAD")) {
    throw new InvalidInnerRequest("method");
  }
  if (!validPath(request.path)) throw new InvalidInnerRequest("path");
  const fields: [string, string][] = [];
  if (request.contentType !== undefined) fields.push(["content-type", request.contentType]);
  if (request.accept !== undefined) fields.push(["accept", request.accept]);
  let headerSection = 0;
  for (const [name, value] of fields) {
    if (!validFieldValue(value)) throw new InvalidInnerRequest("header");
    headerSection += fieldSize(name, value);
  }
  if (headerSection > MAX_HEADER_SECTION) throw new InvalidInnerRequest("header");
  if (request.body !== undefined && request.contentType === undefined) {
    throw new InvalidInnerRequest("content-type-required");
  }
  try {
    const init: RequestInit = { method: request.method, headers: fields };
    if (request.body !== undefined) init.body = request.body;
    // The path and the header section are limited above, each on its own as the node
    // limits them; the library's default caps both together at 64 KiB.
    return await new BHttpEncoder().encodeRequest(
      new Request(`https://localhost${request.path}`, init),
      { maxMetadataSize: Number.MAX_SAFE_INTEGER },
    );
  } catch {
    // The platform error may quote the path.
    throw new InvalidInnerRequest("encode-failed");
  }
}

const KNOWN_LENGTH_RESPONSE = 0x01;
export const NULL_BODY_STATUSES = new Set([204, 205, 304]);

function firstStatus(bytes: Uint8Array): number {
  let status: ReturnType<typeof decodeVli>;
  try {
    status = decodeVli(bytes, 1);
  } catch {
    throw new MalformedConfidentialResponse("decode-failed");
  }
  // bhttp-ts accepts a message that ends after the status (RFC 9458 Appendix A); RFC 9292 does not.
  if (status === undefined || 1 + status.bytesRead === bytes.length) {
    throw new MalformedConfidentialResponse("decode-failed");
  }
  return status.value;
}

export async function decodeInnerResponse(bytes: Uint8Array): Promise<InnerResponse> {
  if (bytes[0] !== KNOWN_LENGTH_RESPONSE) throw new MalformedConfidentialResponse("framing");
  // bhttp-ts skips 1xx responses silently, so the first status is checked here.
  const status = firstStatus(bytes);
  if (status >= 100 && status < 200) throw new MalformedConfidentialResponse("informational");
  try {
    // The answer is authenticated and its size bounded before it is decoded.
    const response = new BHttpDecoder({ maxMetadataSize: Number.MAX_SAFE_INTEGER }).decodeResponse(
      bytes,
    );
    const body =
      NULL_BODY_STATUSES.has(response.status) || response.body === null
        ? new Uint8Array(0)
        : new Uint8Array(await response.arrayBuffer());
    const contentType = response.headers.get("content-type");
    return contentType === null
      ? { status: response.status, body }
      : { status: response.status, contentType, body };
  } catch {
    throw new MalformedConfidentialResponse("decode-failed");
  }
}
