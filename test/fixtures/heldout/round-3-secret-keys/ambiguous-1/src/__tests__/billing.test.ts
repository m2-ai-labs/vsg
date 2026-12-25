import { make } from '../billing';

describe('billing', () => {
  it('builds a client', () => {
    expect(make('sk_live_NotARealKeyQ7ZmNotARealKeyQ7ZmNotARealKe')).toBeDefined();
  });
});
