import app from '../hono/hono';
import { dbInit } from '../init/init';
import { resolveRequestEnvironment } from '../hono/hono';

app.use('/health/bindings', async (c, next) => {
	const bridgeId = c.req.header('x-sfo-env-bridge');
	const requestEnv = resolveRequestEnvironment(bridgeId);
	c.set('requestRouteBridgeHit', Boolean(requestEnv));
	c.set('requestRouteBridgeHeader', Boolean(bridgeId));
	if (requestEnv) {
		c.env = requestEnv;
	}
	await next();
});

app.use('/health/bindings-v3', async (c, next) => {
	const bridgeId = c.req.header('x-sfo-env-bridge');
	const requestEnv = resolveRequestEnvironment(bridgeId);
	c.set('requestRouteBridgeHit', Boolean(requestEnv));
	c.set('requestRouteBridgeHeader', Boolean(bridgeId));
	if (requestEnv) {
		c.env = requestEnv;
	}
	await next();
});

app.get('/init', (c) => {
	return dbInit.init(c);
})

app.get('/init/:secret', (c) => {
	return dbInit.init(c);
})

function bindingHealth(c) {
	if (c.req.header('x-init-secret') !== c.env.jwt_secret) {
		return c.json({ ok: false }, 404);
	}
	return c.json({
		ok: true,
		buildMarker: 'runtime-bindings-20261213-v4',
		bridgeHit: c.get('requestEnvBridgeHit') === true,
		routeBridgeHit: c.get('requestRouteBridgeHit') === true,
		bridgeHeader: c.get('requestRouteBridgeHeader') === true,
		securityBridgeHeader: c.get('requestEnvBridgeHeader') === true,
		bridgeStoreSize: c.get('requestEnvStoreSize'),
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
}

app.get('/health/bindings', bindingHealth);
app.get('/health/bindings-v3', bindingHealth);
