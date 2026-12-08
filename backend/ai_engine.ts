/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { GoogleGenAI } from "@google/genai";
import { config } from "./config";
import { logger } from "./logger";

// Hard timeout for every AI provider call so the chat UI never hangs indefinitely
// when a provider is slow or unreachable. Falls through to the deterministic
// sandbox fallback after timing out.
const AI_REQUEST_TIMEOUT_MS = 15000;

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`AI provider '${label}' timed out after ${ms}ms`));
    }, ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

// Lazily initialize Gemini SDK
let geminiClient: GoogleGenAI | null = null;
function getGeminiClient(): GoogleGenAI | null {
  if (!geminiClient && config.GEMINI_API_KEY && config.GEMINI_API_KEY !== "MY_GEMINI_API_KEY") {
    geminiClient = new GoogleGenAI({
      apiKey: config.GEMINI_API_KEY,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        }
      }
    });
  }
  return geminiClient;
}

/**
 * Unified AI completions dispatcher supporting Groq and Google Gemini.
 * Maps OpenAI API compliant JSON modes and system instructions.
 */
export async function queryAIEngine(
  prompt: string,
  systemInstruction?: string,
  isJson: boolean = false
): Promise<string> {
// 1. Prioritize Groq if configured
  if (config.GROK_API_KEY && config.GROK_API_KEY !== "MY_GROK_API_KEY") {
    try {
      logger.info("AI_ENGINE", "Dispatching inference query to Groq API");
      
      const messages: Array<{ role: string; content: string }> = [];
      if (systemInstruction) {
        messages.push({ role: "system", content: systemInstruction });
      }
      messages.push({ role: "user", content: prompt });

      const body: Record<string, any> = {
        model: "llama-3.3-70b-versatile",
        messages,
        temperature: 0.1
      };

      if (isJson) {
        body.response_format = { type: "json_object" };
      }

const response = await withTimeout(
        fetch("https://api.groq.com/openai/v1/chat/completions", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${config.GROK_API_KEY}`
          },
          body: JSON.stringify(body)
        }),
        AI_REQUEST_TIMEOUT_MS,
        "Groq"
      );

      if (response.ok) {
        const data: any = await response.json();
        const text = data?.choices?.[0]?.message?.content;
        if (text) {
          logger.info("AI_ENGINE", "Successfully resolved response from Groq engine");
          return text.trim();
        }
      } else {
        const errText = await response.text();
        logger.warn("AI_ENGINE", `Groq query returned status ${response.status}: ${errText}. Falling back to Gemini.`);
      }
    } catch (err: any) {
      logger.error("AI_ENGINE", `Exception routed while querying Groq: ${err.message}. Cascading to Gemini fallback.`);
    }
  }

  // 2. Cascade fallback to Gemini API
  const client = getGeminiClient();
  if (client) {
    try {
      logger.info("AI_ENGINE", "Dispatching inference query to Google Gemini API");
      
const response = await withTimeout(
        client.models.generateContent({
          model: "gemini-2.0-flash",
          contents: prompt,
          config: {
            systemInstruction,
            responseMimeType: isJson ? "application/json" : "text/plain",
            temperature: 0.1
          }
        }),
        AI_REQUEST_TIMEOUT_MS,
        "Gemini"
      );

      if (response.text) {
        logger.info("AI_ENGINE", "Successfully resolved response from Google Gemini engine");
        return response.text.trim();
      }
    } catch (err: any) {
      logger.error("AI_ENGINE", `Gemini API query failed: ${err.message}`);
    }
  }

  // 3. Static mock sandbox generator if no operational AI is available (zero-error safety net)
  logger.warn("AI_ENGINE", "No online AI endpoints responded. Initiating localized deterministic fallback.");
  if (isJson) {
    return JSON.stringify({
      classification: "SEC-HIGH",
      severity: "HIGH",
      reasoning: "Deterministic local static fallback matching heuristic risk values.",
      riskScore: 85
    });
  }
  return "Local Sandbox Agent Fallback: Core intelligence engine offline. Operating on pre-configured localized rule templates.";
}
