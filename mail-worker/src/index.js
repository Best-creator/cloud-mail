import app, { bindRequestEnvironment, releaseRequestEnvironment } from './hono/webs';
import { email } from './email/email';
import userService from './service/user-service';
import verifyRecordService from './service/verify-record-service';
import emailService from './service/email-service';
import kvObjService from './service/kv-obj-service';
import oauthService from "./service/oauth-service";
export default {
	 async fetch(req, env, ctx) {

		const url = new URL(req.url)

		if (url.pathname === '/api/health/raw-bindings' &&
			req.headers.get('x-init-secret') === env.jwt_secret) {
			return Response.json({
				buildMarker: 'runtime-bindings-20261213-v2',
				appRouteCount: app.routes.length,
				healthRoutes: app.routes
					.filter(route => route.path.startsWith('/health/'))
					.map(route => route.path)
					.sort(),
				keys: Object.keys(env).sort(),
				db: {
					present: Boolean(env.db),
					type: typeof env.db,
					prepare: typeof env.db?.prepare
				},
				kv: {
					present: Boolean(env.kv),
					type: typeof env.kv
				},
				assets: {
					present: Boolean(env.assets),
					type: typeof env.assets
				}
			});
		}

		if (url.pathname.startsWith('/api/')) {
			url.pathname = url.pathname.replace('/api', '')
			req = new Request(url.toString(), req)
			const bridge = bindRequestEnvironment(req, env);
			try {
				return await app.fetch(bridge.request, env, ctx);
			} finally {
				releaseRequestEnvironment(bridge.bridgeId);
			}
		}

		 if (['/static/','/attachments/'].some(p => url.pathname.startsWith(p))) {
			 return await kvObjService.toObjResp( { env }, url.pathname.substring(1));
		 }

		return new Response('Not Found', { status: 404 });
	},
	email: email,
	async scheduled(c, env, ctx) {
		await verifyRecordService.clearRecord({ env })
		await userService.resetDaySendCount({ env })
		await emailService.completeReceiveAll({ env })
		await oauthService.clearNoBindOathUser({ env })
	},
};
