// The AI libraries the checks recognise, as regex sources of package names. One list, in two parts on purpose.

/**
 * Libraries that take a provider's secret key and whose client ai-key-browser can read. It must stay this narrow: adding a
 * name here without teaching that check the library's client would turn "does not apply" into a pass it did not earn.
 */
export const KEY_LIBRARIES = [
  'openai', '@anthropic-ai\\/sdk', '@google\\/generative-ai', '@google\\/genai', 'ai', '@ai-sdk\\/[^/]+', '@openrouter\\/ai-sdk-provider',
  '@mistralai\\/mistralai', 'groq-sdk', 'cohere-ai', 'replicate', 'langchain', '@langchain\\/[^/]+',
];

/**
 * More libraries that return model output, which ai-output-html judges wherever it is shown. Some need no provider key
 * (ollama runs locally, Bedrock uses cloud credentials); the key check cannot read the clients of the others yet.
 */
export const OUTPUT_ONLY_LIBRARIES = [
  '@azure\\/openai', '@anthropic-ai\\/.+', '@mistralai\\/.+', '@tanstack\\/ai(?:-.+)?', 'ollama', 'ollama-ai-provider(?:-v2)?',
  '@aws-sdk\\/client-bedrock(?:-agent)?-runtime', '@huggingface\\/inference',
];

/** Matches a whole package name from the list. */
export const packagePattern = (libraries) => new RegExp(`^(?:${libraries.join('|')})$`);
