import { Component } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { DomSanitizer } from '@angular/platform-browser';

@Component({ selector: 'app-notice', template: '<div [innerHTML]="notice"></div>' })
export class NoticeComponent {
  notice: unknown;

  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {
    const raw = this.route.snapshot.queryParamMap.get('notice') ?? '';
    this.notice = this.sanitizer.bypassSecurityTrustHtml(raw);
  }
}
