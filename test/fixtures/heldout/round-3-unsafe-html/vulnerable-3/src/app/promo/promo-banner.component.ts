import { Component, OnInit, inject } from '@angular/core';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';

@Component({
  selector: 'app-promo-banner',
  standalone: true,
  templateUrl: './promo-banner.component.html',
})
export class PromoBannerComponent implements OnInit {
  private readonly sanitizer = inject(DomSanitizer);
  banner: SafeHtml = '';

  ngOnInit(): void {
    const query = new URLSearchParams(window.location.search);
    const headline = query.get('headline') ?? 'Welcome back';
    this.banner = this.sanitizer.bypassSecurityTrustHtml('<em>' + headline + '</em>');
  }
}
