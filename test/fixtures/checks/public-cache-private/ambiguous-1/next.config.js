module.exports = {
  async headers() {
    return [{ source: '/((?!api|_next).*)', headers: [{ key: 'Cache-Control', value: 'public, s-maxage=300' }] }];
  },
};
