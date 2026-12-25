import { renderMarkdown } from '../lib/markdown.js';

// Static help text shipped with the app. It never contains user input.
const HELP_MARKDOWN = `# Getting started

Create an invoice from the **Billing** page, then share it with your customer.

# Paying an invoice

Customers pay by card. You are emailed when the payment arrives.`;

const HELP_HTML = renderMarkdown(HELP_MARKDOWN);

export default function HelpArticle() {
  return <article dangerouslySetInnerHTML={{ __html: HELP_HTML }} />;
}
