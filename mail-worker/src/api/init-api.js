import app from '../hono/hono';
import { dbInit } from '../init/init';

app.get('/init', (c) => {
	return dbInit.init(c);
})

app.get('/init/:secret', (c) => {
	return dbInit.init(c);
})

app.get('/health/bindings', (c) => {
	if (c.req.header('x-init-secret') !== c.env.jwt_secret) {
		return c.json({ ok: false }, 404);
	}
	return c.json({
		ok: true,
		buildMarker: 'runtime-bindings-20261213-v2',
		bridgeHit: c.get('requestEnvBridgeHit') === true,
		keys: Object.keys(c.env).sort(),
		db: {
			present: Boolean(c.env.db),
			type: typeof c.env.db,
			prepare: typeof c.env.db?.prepare
		},
		kv: {
			present: Boolean(c.env.kv),
			type: typeof c.env.kv
		},
		assets: {
			present: Boolean(c.env.assets),
			type: typeof c.env.assets
		}
	});
})
