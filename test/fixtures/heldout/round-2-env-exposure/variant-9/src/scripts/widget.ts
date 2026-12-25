const { PUBLIC_WIDGET_AUTH } = import.meta.env;

export function mountWidget(el: HTMLElement) {
  el.dataset.auth = PUBLIC_WIDGET_AUTH;
}
