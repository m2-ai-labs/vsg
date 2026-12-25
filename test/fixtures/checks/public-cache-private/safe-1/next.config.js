module.exports = {
  async headers() {
    return [
      { source: '/_next/static/:path*', headers: [{ key: 'Cache-Control', value: 'public, max-age=31536000, immutable' }] },
      { source: '/:all*(svg|jpg|png|woff2)', headers: [{ key: 'Cache-Control', value: 'public, max-age=86400' }] },
    ];
  },
};
