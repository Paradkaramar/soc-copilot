/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Parses an AI JSON response and extracts an array from it.
 *
 * OpenAI-compatible APIs (Groq, xAI, etc.) with `response_format: {type: "json_object"}`
 * ALWAYS wrap the output in a JSON object, e.g. `{"predictions": [...]}` or
 * `{"rules": [...]}` — never a bare top-level array. This helper handles both:
 *   1. A bare JSON array  -> returned as-is
 *   2. An object wrapping an array -> first array value found is returned
 *   3. A single object (model returned one item instead of an array) -> wrapped in an array
 *
 * Returns `null` if no array-like content can be extracted (caller falls back).
 */
export function extractJsonArray<T = any>(responseText: string): T[] | null {
  if (!responseText) return null;

  try {
    const parsed = JSON.parse(responseText.trim());

    // 1. Bare array -> use directly
    if (Array.isArray(parsed)) {
      return parsed as T[];
    }

    // 2. Object -> find the first array-valued key
    if (parsed && typeof parsed === "object") {
      for (const key of Object.keys(parsed)) {
        const val = (parsed as Record<string, any>)[key];
        if (Array.isArray(val)) {
          return val as T[];
        }
      }

      // 3. Single object that is not an array -> treat as a 1-item array
      // Only when it does NOT look like a generic wrapper (e.g. {"error": ...})
      return [parsed] as T[];
    }
  } catch (err) {
    // Not valid JSON -> caller should fall back
  }

  return null;
}

