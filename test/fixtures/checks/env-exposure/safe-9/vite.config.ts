const pkg = { version: '1' };
export default { envPrefix: 'VITE_', define: { __VERSION__: JSON.stringify(pkg.version), 'process.env.NODE_ENV': JSON.stringify(process.env.NODE_ENV) } };
