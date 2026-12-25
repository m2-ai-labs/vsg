import { Component } from "@angular/core";
import { DomSanitizer, SafeHtml, SafeUrl } from "@angular/platform-browser";
import DOMPurify from "dompurify";

@Component({ selector: "app-result", template: "<div [innerHTML]='html'></div>" })
export class ResultComponent {
  html: SafeHtml = "";
  link: SafeUrl = "";

  constructor(private sanitizer: DomSanitizer) {}

  fromQuery(queryParam: string, base: string) {
    // ruleid: vsg-angular-sanitizer-bypass
    this.html = this.sanitizer.bypassSecurityTrustHtml(queryParam);
    // ruleid: vsg-angular-sanitizer-bypass
    this.link = this.sanitizer.bypassSecurityTrustUrl(base + queryParam);
    // ruleid: vsg-angular-sanitizer-bypass
    const script = this.sanitizer.bypassSecurityTrustScript(queryParam);
    // ruleid: vsg-angular-sanitizer-bypass
    const frame = this.sanitizer.bypassSecurityTrustResourceUrl(`https://example.com/${queryParam}`);
    return [script, frame];
  }

  constants() {
    // ok: vsg-angular-sanitizer-bypass
    this.html = this.sanitizer.bypassSecurityTrustHtml("<b>static</b>");
    // ok: vsg-angular-sanitizer-bypass
    this.link = this.sanitizer.bypassSecurityTrustUrl("https://example.com/");
    // ok: vsg-angular-sanitizer-bypass
    return this.sanitizer.bypassSecurityTrustResourceUrl("https://example.com/embed");
  }

  sanitized(queryParam: string) {
    // ok: vsg-angular-sanitizer-bypass
    this.html = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(queryParam));
  }
}
