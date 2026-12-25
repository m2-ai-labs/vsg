const edge = [{ key: 'Cache-Control', value: 'public, s-maxage=600' }];

export default {
  async headers() {
    return [{ source: '/dashboard/:path*', headers: edge }];
  },
};
