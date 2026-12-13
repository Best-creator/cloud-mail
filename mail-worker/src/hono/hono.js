import { Hono } from 'hono';
const app = new Hono();
const requestEnvironments = globalThis.__sfoRequestEnvironments ??
	(globalThis.__sfoRequestEnvironments = new Map());

app.use('*', async (c, next) => {
	const bridgeId = c.req.header('x-sfo-env-bridge');
	const requestEnv = bridgeId ? requestEnvironments.get(bridgeId) : undefined;
	c.set('requestEnvBridgeHit', Boolean(requestEnv));
	if (requestEnv) {
		c.env = requestEnv;
	}
	await next();
});

import result from '../model/result';
import { cors } from 'hono/cors';

app.use('*', cors());

app.onError((err, c) => {
	if (err.name === 'BizError') {
		console.log(err.message);
	} else {
		console.error(err);
	}

	if (err.message === `Cannot read properties of undefined (reading 'get')`) {
		return c.json(result.fail('KV数据库未绑定 KV database not bound',502));
	}

	if (err.message === `Cannot read properties of undefined (reading 'put')`) {
		return c.json(result.fail('KV数据库未绑定 KV database not bound',502));
	}

	if (err.message === `Cannot read properties of undefined (reading 'prepare')`) {
		return c.json(result.fail('D1数据库未绑定 D1 database not bound',502));
	}

	return c.json(result.fail(err.message, err.code));
});

export default app;
export function bindRequestEnvironment(request, env) {
	const bridgeId = crypto.randomUUID();
	const headers = new Headers(request.headers);
	headers.set('x-sfo-env-bridge', bridgeId);
	requestEnvironments.set(bridgeId, env);
	return {
		request: new Request(request, { headers }),
		bridgeId
	};
}
export function releaseRequestEnvironment(bridgeId) {
	requestEnvironments.delete(bridgeId);
}
export function resolveRequestEnvironment(bridgeId) {
	return bridgeId ? requestEnvironments.get(bridgeId) : undefined;
}
export function requestEnvironmentStoreSize() {
	return requestEnvironments.size;
}


