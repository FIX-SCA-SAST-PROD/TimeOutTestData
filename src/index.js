const express = require("express");
const eventHandler = require("./handlers/githubEventHandlers");
const logger = require('../src/utils/logging')
const appConfig = require("./app-config");
const { maskSensitiveData, decryptSensitiveFields} = require("./utils/util");
const { filterWebhookPayload } = require("./utils/webhookPayloadFilter");
const { connectDatabase } = require("./db");
const { configAppForHost, appExist, getHostByVeracodeOrgId, getOrganizations, storeCredentials, getConfigByHost,
    fetchAppDetailsByAuthCode, getStatusByOrganizationIds, setupOrganizationForScan, updateOrganizationsCredentials,
    fetchGithubOrganizations,
    executeManualScan, fetchAllRepositories, linkMarketplaceOrganizations, uninstallOrganizations, executeScheduledSecretsRemoval
} = require("./services/service");
const {HttpStatusCode} = require("axios");
const { AppStatus } = require("./constant");
const { getClaimsFromPrincipal, getPrincipalFromHeaders, sanitizeRequest, validatePrincipal} = require("./middlewares/authenticationService");
const probotManager = require("./services/probotManager");
const { validatePAT } = require("./services/githubService");
const expressApp = express();
const jsonParser = express.json();
expressApp.use((req, res, next) => {
    if (req.path === '/api/v1/event') {
        // Skip JSON parsing for this route
        return next();
    }
    // Apply default JSON parser for all other routes
    jsonParser(req, res, next);
});

// Middleware to extract and set x-conversation-id in logger context for all requests
expressApp.use((req, _, next) => {
    const conversationId = req.headers['x-conversation-id'] || '';
    req.conversationId = conversationId;
    logger.setConversationId(conversationId);
    next();
});

expressApp.use(sanitizeRequest);

let isReady = false;
(async () => {
    try {
        await connectDatabase();
        isReady = true;
        logger.info('Application is ready after successful database connection');
    } catch (error) {
        logger.error(`Fatal: Failed to connect to database during startup. Terminating application: ${error.message}`);
        process.exit(1);
    }
})();

// Smart garbage collection: only trigger when heap utilization exceeds 75% (reduces overhead)
if (global.gc) {
    setInterval(() => {
        try {
            const mem = process.memoryUsage();
            const heapUsed = mem.heapUsed;
            const heapTotal = mem.heapTotal;
            const heapUtilization = (heapUsed / heapTotal) * 100;

            if (heapUtilization > 75) {
                const before = process.memoryUsage();
                global.gc();
                const after = process.memoryUsage();
                const heapDiff = before.heapUsed - after.heapUsed;
                const freed = Math.round(heapDiff / 1024 / 1024);
                const heapUsedMBVal = after.heapUsed / 1024 / 1024;
                const heapUsedMB = Math.round(heapUsedMBVal);
                const heapTotalMBVal = after.heapTotal / 1024 / 1024;
                const heapTotalMB = Math.round(heapTotalMBVal);

                const heapUtilizationStr = heapUtilization.toFixed(1);
                logger.info(`[GC] Forced garbage collection triggered (${heapUtilizationStr}% utilization) - Freed: ${freed}MB | Heap: ${heapUsedMB}MB/${heapTotalMB}MB`);
            }
        } catch (err) {
            logger.error(`Error during garbage collection check: ${err.message}`);
        }
    }, 10 * 1000); // Check every 10 seconds (low overhead check)
} else {
    logger.warn(`[GC] Node.js running without --expose-gc flag. Smart garbage collection disabled. Consider restarting with: NODE_OPTIONS="--expose-gc"`);
}

// Scheduled secrets removal job
const deletionIntervalConfig = appConfig().deletionInterval;
setInterval(async () => {
    try {
        const deletionInterval = deletionIntervalConfig;
        const intervalInMs = deletionInterval / 1000 / 60 / 60;
        const intervalInHours = intervalInMs.toFixed(1);
        logger.info(`Executing the secret cleanup job every ${intervalInHours} hour(s).`);
        await executeScheduledSecretsRemoval();
    } catch (err) {
        logger.error(`Scheduled secret cleanup job failure: ${err.stack || err}`);
    }
}, deletionIntervalConfig);

// Use raw body parser specifically for GitHub webhooks to allow signature verification.
// This is required because GitHub signs raw payloads, and Probot verifies them as-is.
expressApp.use("/api/v1/event", express.raw({ type: "*/*", limit: "50mb" }));
expressApp.post("/api/v1/event", async (req, res) => {
    const githubHostName = appConfig().github_hostName;
    const host = req.headers["x-github-enterprise-host"] || githubHostName;
    const eventName = req.headers["x-github-event"];
    const eventId = req.headers["x-github-delivery"];

    // Memory before event processing
    const memBefore = process.memoryUsage();
    const heapUsedBefore = memBefore.heapUsed / 1024 / 1024;
    const heapBefore = Math.round(heapUsedBefore);
    const heapTotalBefore = memBefore.heapTotal / 1024 / 1024;
    const heapMaxBefore = Math.round(heapTotalBefore);
    const rssUsedBefore = memBefore.rss / 1024 / 1024;
    const rssBefore = Math.round(rssUsedBefore);
    const externalUsedBefore = memBefore.external / 1024 / 1024;
    const externalBefore = Math.round(externalUsedBefore);

    // Log payload size to track memory consumption
    let payloadSizeMB = 0;
    if (req.body) {
        const payloadSize = req.body.length / 1024 / 1024;
        payloadSizeMB = Math.round(payloadSize);
    }
    const payloadWarning = payloadSizeMB > 24 ? `⚠️ LARGE PAYLOAD (${payloadSizeMB}MB) | ` : '';

    logger.info(
        `📥 Event Received: ${eventName} (ID: ${eventId}) from ${host} | ` +
        `${payloadWarning}` +
        `Heap: ${heapBefore}MB/${heapMaxBefore}MB | RSS: ${rssBefore}MB | External: ${externalBefore}MB`
    );

    let probotConfig = await getConfigByHost(host);

    const probotapp = probotConfig.probotapp;
    decryptSensitiveFields(probotapp);

    if (!probotConfig) {
        const encodedHost = encodeURIComponent(host);
        return res.status(HttpStatusCode.NotFound).send(`Unknown GitHub host: ${encodedHost}`);
    }

    try {
        const probotapp = probotConfig?.probotapp;
        const probotOptions = {
            appId: probotapp?.appId,
            privateKey: probotapp?.privateKey,
            secret: probotapp?.webhookSecret
        };

        if (host !== githubHostName) {
            probotOptions.baseUrl = `https://${host}/api/v3`;
            probotOptions.host = host;
            probotOptions.port = 443;
        }

        // Use singleton Probot instance instead of creating new one per request
        const hostname = host;
        const appId = probotOptions.appId;
        let probot = probotManager.getInstance(hostname, appId);
        if (!probot) {
            logger.info(`Creating new Probot instance for host: ${host}`);
            const options = probotOptions;
            const hostname = host;
            probot = await probotManager.getOrCreateInstance(options, hostname);
            // Extract only essential headers needed by handlers - avoid passing full req.headers to prevent memory retention
            const essentialHeaders = {
                'x-github-enterprise-host': req.headers['x-github-enterprise-host'],
                'x-github-event': req.headers['x-github-event'],
                'x-github-delivery': req.headers['x-github-delivery'],
                'x-hub-signature-256': req.headers['x-hub-signature-256'],
                'x-conversation-id': req.headers['x-conversation-id']
            };
            const loadHandler = (app) => eventHandler(app, essentialHeaders);
            await probot.load(loadHandler);
            logger.info(`Loaded event handlers for new Probot instance: ${host}`);

            // Setup payload filtering to reduce memory footprint
            // Intercept webhook event emissions to filter payload before handlers receive it
            const originalEmit = probot.webhooks.emit;
            probot.webhooks.emit = function(eventName, context, ...args) {
                if (context && context.payload) {
                    const filteredPayload = filterWebhookPayload(context.payload);
                    context.payload = filteredPayload;
                }
                const result = originalEmit.call(this, eventName, context, ...args);
                return result;
            };
        } else {
            logger.info(`Reusing existing Probot instance for host: ${host} (handlers already loaded)`);
        }

        // Create minimal eventPayload - only include fields needed for signature verification
        // Keep payload reference minimal: convert buffer to string ONLY for verification
        const bodyBuffer = req.body;
        const payloadString = bodyBuffer.toString();
        const eventPayload = {
            id: req.headers["x-github-delivery"],
            name: req.headers["x-github-event"],
            signature: req.headers["x-hub-signature-256"],
            payload: payloadString, // GitHub requires raw payload for signature verification
            // Only include essential headers needed by Probot
            'x-github-event': req.headers["x-github-event"],
            'x-github-delivery': req.headers["x-github-delivery"],
            'x-hub-signature-256': req.headers["x-hub-signature-256"],
            'user-agent': req.headers["user-agent"],
            'x-github-hook-id': req.headers["x-github-hook-id"],
            'x-github-hook-installation-target-id': req.headers["x-github-hook-installation-target-id"],
            'x-github-hook-installation-target-type': req.headers["x-github-hook-installation-target-type"]
        };

        const processingStart = Date.now();
        try {
            const payload = eventPayload;
            await probot.webhooks.verifyAndReceive(payload);
        } finally {
            // CRITICAL: Clear large payload immediately after verification
            // This allows the 50-100MB payload string to be garbage collected
            delete eventPayload.payload;
            // eventPayload variable goes out of scope and will be GC'd automatically
        }
        const processingEnd = Date.now();
        const processingDuration = processingEnd - processingStart;

        // Memory after event processing
        const memAfter = process.memoryUsage();
        const heapUsedAfter = memAfter.heapUsed / 1024 / 1024;
        const heapAfter = Math.round(heapUsedAfter);
        const heapTotalAfter = memAfter.heapTotal / 1024 / 1024;
        const heapMaxAfter = Math.round(heapTotalAfter);
        const rssUsedAfter = memAfter.rss / 1024 / 1024;
        const rssAfter = Math.round(rssUsedAfter);
        const externalUsedAfter = memAfter.external / 1024 / 1024;
        const externalAfter = Math.round(externalUsedAfter);
        const heapDelta = heapAfter - heapBefore;
        const rssDelta = rssAfter - rssBefore;

        logger.info(
            `✅ Event Completed: ${eventName} (ID: ${eventId}) from ${host} | ` +
            `Duration: ${processingDuration}ms | ` +
            `Heap: ${heapAfter}MB/${heapMaxAfter}MB (Δ ${heapDelta > 0 ? '+' : ''}${heapDelta}MB) | ` +
            `RSS: ${rssAfter}MB (Δ ${rssDelta > 0 ? '+' : ''}${rssDelta}MB) | ` +
            `External: ${externalAfter}MB`
        );

        res.status(HttpStatusCode.Ok).send(`${eventName} event has been processed successfully.`);
    } catch (error) {
        // Memory on error
        const memError = process.memoryUsage();
        const heapUsedError = memError.heapUsed / 1024 / 1024;
        const heapError = Math.round(heapUsedError);
        const heapTotalError = memError.heapTotal / 1024 / 1024;
        const heapMaxError = Math.round(heapTotalError);

        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(
            `❌ Event Failed: ${eventName} (ID: ${eventId}) from ${host} | ` +
            `Heap: ${heapError}MB/${heapMaxError}MB | ` +
            `Error: ${errorDetailsStr}`
        );
        const encodedEventName = encodeURIComponent(eventName);
        const encodedHost = encodeURIComponent(host);
        res.status(HttpStatusCode.InternalServerError).send(`Error processing ${encodedEventName} event from analytics_host: ${encodedHost}`);
    }
});

expressApp.get('/health-check', (req, res) => {
    const uptime = process.uptime();
    const timestamp = Date.now();
    const healthcheck = {
        uptime: uptime,
        message: 'OK',
        timestamp: timestamp
    };
    try {
        res.status(HttpStatusCode.Ok).send(healthcheck);
    } catch (error) {
        healthcheck.message = error;
        res.status(HttpStatusCode.InternalServerError).send();
    }
});

expressApp.get('/', (req, res) => {
    return res.status(HttpStatusCode.Ok).send('Hello World');
});

expressApp.post('/api/v1/storeCredentials', validatePrincipal, async (req, res) => {

    const principal = getPrincipalFromHeaders(req.headers);
    const claims = await getClaimsFromPrincipal(principal);
    const claimsSub = claims?.sub;
    const veracodeOrganizationId = claimsSub?.organizationId;
    const veracodeUserId = claimsSub?.userId;
    const requestBody = req.body;

    if(!requestBody.hostName){
        logger.error(`hostName is required`);
        res.status(HttpStatusCode.Ok).send({status:HttpStatusCode.NotFound, message: "hostName is required" });
        return;
    }

    if(!requestBody.organizationId){
        logger.error(`organizationId is required`);
        res.status(HttpStatusCode.Ok).send({status:HttpStatusCode.NotFound, message: "organizationId is required" });
        return;
    }

    if(!requestBody.accessToken){
        logger.error(`PAT is required`);
        res.status(HttpStatusCode.Ok).send({status:HttpStatusCode.NotFound, message: "PAT is required" });
        return;
    }

    try {
        const requestData = { ...requestBody, veracodeOrganizationId , veracodeUserId }
        const maskedData = maskSensitiveData(requestData);
        const maskedBody = maskedData;
        logger.info(`Received payload for the hostName ${requestBody.hostName} : ${JSON.stringify(maskedBody)}`);
        const uiResponse = await storeCredentials(requestData);
        res.status(HttpStatusCode.Ok).send(uiResponse)
    } catch (error) {
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to store credentials for host ${requestBody.hostName}: ${errorDetailsStr}`);
        res.status(HttpStatusCode.Ok).send({
            status: HttpStatusCode.InternalServerError,
            message: `Unexpected error in storing the credentials.`,
            error: error instanceof Error ? error.message : String(error),
        });
    }
});

expressApp.get('/api/v1/validate/:hostName', validatePrincipal, async (req, res) => {
    const { hostName } = req.params;
    logger.info(`Initiating process to verify app exist or not for ${hostName} host.`);

    try {
        if (!hostName) {
            return res.status(HttpStatusCode.Ok).send({
                status: HttpStatusCode.NotFound,
                message: "Missing required parameter 'hostName'",
            });
        }

        const response = await appExist(hostName);
        return res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Error occurred while verifying app exist or not in ${hostName} host: ${errorDetailsStr}`);
        return res.status(HttpStatusCode.Ok).send({
            status: HttpStatusCode.InternalServerError,
            message: `Internal server error while checking app existence for ${hostName} host`,
            error: error instanceof Error ? error.message : String(error),
        });
    }
});

expressApp.get('/api/v1/hosts', validatePrincipal ,async (req, res) => {
    const principal = getPrincipalFromHeaders(req.headers);
    const claims = await getClaimsFromPrincipal(principal);
    const claimsSub = claims?.sub;
    const veracodeOrganizationId = claimsSub?.organizationId;
    const veracodeUserId = claimsSub?.userId;

    logger.info(`Processing request to retrieve hostnames for veracodeOrganizationId: ${veracodeOrganizationId}`);
    try {
        const response = await getHostByVeracodeOrgId(veracodeOrganizationId, veracodeUserId);
        return res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to retrieve hostnames for veracodeOrganizationId: ${veracodeOrganizationId}. Error: ${errorDetailsStr}`, error);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while retrieving hostname data.",
            error: error instanceof Error ? error.message : String(error)
        });
    }
});

expressApp.post('/api/v1/status', validatePrincipal, async (req, res) => {
    const principal = getPrincipalFromHeaders(req.headers);
    const claims = await getClaimsFromPrincipal(principal);
    const claimsSub = claims?.sub;
    const veracodeOrganizationId = claimsSub?.organizationId;
    const veracodeUserId = claimsSub?.userId;
    const {hostName, organizationIds} = req.body;

    try {
        logger.info(`Processing request to fetch status for host: ${hostName} and organizationIds: ${organizationIds}`);

        const fetchedOrganizations = await getStatusByOrganizationIds(hostName, veracodeOrganizationId, veracodeUserId, organizationIds);
        res.status(HttpStatusCode.Ok).send(fetchedOrganizations);
    } catch (error) {
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to fetch organizations for the host ${hostName} by ${organizationIds} organizationIds ,Error : ${errorDetailsStr}`);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while fetching organizations.",
            error: error instanceof Error ? error.message : String(error),
        });
    }
});

expressApp.post('/api/v1/fetchOrganizations', validatePrincipal ,async (req, res) => {
    const principal = getPrincipalFromHeaders(req.headers);
    const claims = await getClaimsFromPrincipal(principal);
    const claimsSub = claims?.sub;
    const veracodeOrganizationId = claimsSub?.organizationId;
    const veracodeUserId = claimsSub?.userId;

    try {
        const {hostName, userPat, page, limit} = req.body;
        logger.info(`Processing request to fetch organizations for host: ${hostName}.`);

        const fetchedOrganizations = await getOrganizations(hostName, userPat, page, limit, veracodeOrganizationId, veracodeUserId);
        res.status(HttpStatusCode.Ok).send(fetchedOrganizations);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorMessageStr = JSON.stringify(errorMessage);
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to fetch organizations for the host ,Error: ${errorMessageStr} : ${errorDetailsStr}`);

        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while fetching organizations.",
            error: errorMessage,
        });
    }
});

expressApp.post('/api/v1/validatePAT', validatePrincipal, async (req, res) => {
    try {
        const principal = getPrincipalFromHeaders(req.headers);
        const claims = await getClaimsFromPrincipal(principal);
        const claimsSub = claims?.sub;
        const veracodeOrganizationId = claimsSub?.organizationId;
        const veracodeUserId = claimsSub?.userId;
        const {hostName, token} = req.body;

        if (!hostName || !token) {
            logger.warn(`Missing required parameters: hostName or pat`);
            return res.status(HttpStatusCode.Ok).json({
                status: HttpStatusCode.BadRequest,
                message: "hostName and token are required.",
            });
        }

        logger.info(`Processing request to validate PAT for hostName: ${hostName}, veracodeOrganizationId: ${veracodeOrganizationId}, veracodeUserId: ${veracodeUserId}`);
        const result = await validatePAT(hostName, token, veracodeOrganizationId, veracodeUserId);

        res.status(HttpStatusCode.Ok).json(result);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorMessageStr = JSON.stringify(errorMessage);
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to validate PAT. Error: ${errorMessageStr} : ${errorDetailsStr}`);

        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while validating PAT.",
            error: errorMessage,
        });
    }
});

//ToDo: remove it before going to production
expressApp.post('/api/v1/setupApp', validatePrincipal, async (req, res) => {
    const {appDetails} = req.body;

    await configAppForHost(appDetails);
    return res.status(HttpStatusCode.Ok).json({
        status: HttpStatusCode.Created
    });
});

expressApp.post('/api/v1/fetchAppDetailsByAuthCode', validatePrincipal, async (req, res) => {
    try {
        const principal = getPrincipalFromHeaders(req.headers);
        const claims = await getClaimsFromPrincipal(principal);
        const claimsSub = claims?.sub;
        const veracodeOrganizationId = claimsSub?.organizationId;
        const veracodeUserId = claimsSub?.userId;

        const {code, state, hostName, region} = req.body;
        const response = await fetchAppDetailsByAuthCode(hostName, code, state, veracodeOrganizationId, veracodeUserId, region);
        res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        let errorStack = null;
        if (error && error.stack) {
            errorStack = error.stack;
        }
        const errorMessageStr = JSON.stringify(errorMessage);
        const errorStackStr = JSON.stringify(errorStack);
        logger.error(`Failed to setup host error: ${errorMessageStr} : ${errorStackStr}`);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while fetching app details.",
            error: errorMessage,
        });
    }
});

expressApp.put("/api/v1/updateCredentials", validatePrincipal, async(req,res)=>{
    const requestBody = req.body;
    logger.info(`Initiating process to update the credential for ${requestBody.hostName} host.`);

    if(!requestBody.hostName){
        logger.error(`hostName is required`);
        res.status(HttpStatusCode.Ok).send({status:HttpStatusCode.NotFound, message: "hostName is required"});
        return;
    }

    if(!requestBody.accessToken){
        logger.error(`PAT is required`);
        res.status(HttpStatusCode.Ok).send({status:HttpStatusCode.NotFound, message: "PAT is required"});
        return;
    }
    try {
        const principal = getPrincipalFromHeaders(req.headers);
        const claims = await getClaimsFromPrincipal(principal);
        const veracodeOrganizationId = claims?.sub?.organizationId;
        const veracodeUserId = claims?.sub?.userId;

        const updateResponse =  await updateOrganizationsCredentials(requestBody, veracodeOrganizationId, veracodeUserId);
        res.status(HttpStatusCode.Ok).send(updateResponse);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorMessageStr = JSON.stringify(errorMessage);
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Unexpected error while updating the credentials, Error: ${errorMessageStr}: ${errorDetailsStr}`);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while updating organizations secrets.",
            error: errorMessage,
        });
    }
});

expressApp.post('/api/v1/retry', async (req, res) => {
    try {
        let organizationData = {
            name: req.body.organizationName,
            path: req.body.organizationPath,
            appStatus: AppStatus.Installing,
            organizationId: req.body.organizationId,
            hostName: req.body.hostName
        };
        const response = await setupOrganizationForScan(organizationData);
        res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorMessageStr = JSON.stringify(errorMessage);
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to retry the installation. Error: ${errorMessageStr} : ${errorDetailsStr}`);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while retrying the installation.",
            error: errorMessage,
        });
    }
});

expressApp.post('/api/v1/fetchGithubOrganizations', validatePrincipal, async (req,res) => {
    try{
        const {hostName, userPat, organizationType = 'all'} = req.body;
         const principal = getPrincipalFromHeaders(req.headers);
        const claims = await getClaimsFromPrincipal(principal);
        const claimsSub = claims?.sub;
        const veracodeOrganizationId = claimsSub?.organizationId;
        const veracodeUserId = claimsSub?.userId;
        logger.info(`Processing request to fetch organizations for veracodeOrganizationId: ${veracodeOrganizationId}, veracodeUserId: ${veracodeUserId}, organizationType: ${organizationType}`)
        const response = await fetchGithubOrganizations(hostName, userPat, veracodeOrganizationId, veracodeUserId, organizationType)
        res.status(HttpStatusCode.Ok).send(response);
    }
    catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        let errorDetails = String(error);
        if (error && error.stack) {
            errorDetails = error.stack;
        } else if (error && error.message) {
            errorDetails = error.message;
        }
        const errorMessageStr = JSON.stringify(errorMessage);
        const errorDetailsStr = JSON.stringify(errorDetails);
        logger.error(`Failed to list organizations. Error: ${errorMessageStr} : ${errorDetailsStr}`);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while listing organizations.",
            error: errorMessage,
            data: []
        });
    }
})

const jsonMiddleware = express.json();
expressApp.post('/api/v1/executeScan', jsonMiddleware, async (req, res) => {
    const requestStartTime = Date.now();

    try {
        const requestBody = req.body || {};
        const hostName = requestBody.hostName;
        const organizationId = requestBody.organizationId;
        const installationId = requestBody.installationId;
        const repositoryName = requestBody.repositoryName;
        const repositoryId = requestBody.repositoryId;
        const repoFullPath = requestBody.repoFullPath;

        logger.info(`Received manual executeScan request: ${JSON.stringify({
            hostName: hostName || "missing",
            organizationId: organizationId || "missing",
            installationId: installationId || "missing",
            repositoryName: repositoryName || "missing",
            repositoryId: repositoryId || "missing",
            repoFullPath: repoFullPath || "missing",
        })}`);

        const result = await executeManualScan({
            hostName,
            organizationId,
            installationId,
            repositoryName,
            repositoryId,
            repoFullPath,
            headers: req.headers,
        });

        const requestEndTime = Date.now();
        const durationMs = requestEndTime - requestStartTime;

        const resultData = result.data;
        const repositoryName = resultData?.repositoryName;
        const repositoryFullName = resultData?.repositoryFullName;
        const branch = resultData?.branch;
        logger.info(`Manual executeScan completed: ${JSON.stringify({
            status: result.status,
            message: result.message,
            repositoryName: repositoryName,
            repositoryFullName: repositoryFullName,
            branch: branch,
            durationMs,
        })}`);

        const statusCode = result.status || HttpStatusCode.Ok;
        return res.status(statusCode).json(result);

    } catch (error) {
        const requestEndTime = Date.now();
        const durationMs = requestEndTime - requestStartTime;
        const errorMessage = error instanceof Error ? error.message : String(error);
        const errorStack = error instanceof Error ? error.stack : undefined;

        logger.error(
            `Unexpected error while processing executeScan request. DurationMs: ${durationMs}. Error: ${errorMessage}`,
            errorStack
        );

        return res.status(HttpStatusCode.InternalServerError).json({
            status: HttpStatusCode.InternalServerError,
            message: "Unexpected error while executing manual scan.",
            error: errorMessage,
        });
    }
});

expressApp.post('/api/v1/linkMarketplaceOrganizations', validatePrincipal, async (req, res) => {
    const principal = getPrincipalFromHeaders(req.headers);
    const claims = await getClaimsFromPrincipal(principal);
    const claimsSub = claims?.sub;
    const veracodeOrganizationId = claimsSub?.organizationId;
    const veracodeUserId = claimsSub?.userId;

    const { organizations, hostName } = req.body;

    logger.info(`[linkMarketplaceOrganizations] API Request received. organizations: ${JSON.stringify(organizations)}, veracodeOrgId: ${veracodeOrganizationId}, veracodeUserId: ${veracodeUserId}, hostName: ${hostName}`);

    try {
        const response = await linkMarketplaceOrganizations(organizations, veracodeOrganizationId, veracodeUserId, hostName);
        return res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : 'Unknown error';
        logger.error(`[linkMarketplaceOrganizations] Unexpected error in API. Error: ${errorMessage}, veracodeOrgId: ${veracodeOrganizationId}, veracodeUserId: ${veracodeUserId}`, error);
        return res.status(HttpStatusCode.Ok).send({
            status: HttpStatusCode.InternalServerError,
            message: 'Unexpected error while linking marketplace organizations',
            error: errorMessage
        });
    }
});

expressApp.post('/api/v1/uninstallOrganizations', validatePrincipal, async (req, res) => {
    const principal = getPrincipalFromHeaders(req.headers);
    const claims = await getClaimsFromPrincipal(principal);
    const veracodeOrganizationId = claims?.sub?.organizationId;
    const veracodeUserId = claims?.sub?.userId;

     const { organizations, hostName, token } = req.body;

    logger.info(`Processing request to uninstall organizations: ${JSON.stringify(organizations)}, veracodeOrgId: ${veracodeOrganizationId}, veracodeUserId: ${veracodeUserId}, hostName: ${hostName}`);

    try {
        const response = await uninstallOrganizations(hostName, organizations, token, veracodeOrganizationId, veracodeUserId);
        res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        logger.error(`Failed to uninstall organization. Error: ${errorMessage}, veracodeOrgId: ${veracodeOrganizationId}, veracodeUserId: ${veracodeUserId}`, error);
        return res.status(HttpStatusCode.Ok).json({
            status: HttpStatusCode.InternalServerError,
            message: "Internal server error while uninstalling organization.",
            error: errorMessage,
        });
    }
});

expressApp.post('/api/v1/fetchRepositories', async (req, res) => {
    const {organizationId, existingRepositories} = req.body
    try {
      logger.info(`Received request to fetch repositories from Scheduled Service for organizationId: ${organizationId}.`);
        const response = await fetchAllRepositories(organizationId, existingRepositories);
        res.status(HttpStatusCode.Ok).send(response);
    } catch (error) {
        const errorMsg = error instanceof Error ? error.message : String(error);
        logger.error(`Unexpected error in getting repositories for organizationId: ${organizationId} : ${JSON.stringify(errorMsg)}`);
        res.status(HttpStatusCode.Ok).json({status: HttpStatusCode.InternalServerError, message: `Failed to retrieve repositories`});
    }
});

// SCA Fix Completion Endpoint
const { handleFixCompletion } = require('./services/fix-completion-service');

expressApp.post('/api/fix-completed', jsonMiddleware, async (req, res) => {
    const timeout = 40000;
    req.setTimeout(timeout);

    const payload = req.body;

    const fixJobId = payload?.fix_job_id;
    const workflowRunId = payload?.workflow_run_id;
    const status = payload?.status;
    logger.info(`[FIX_COMPLETED] Callback received: job=${fixJobId}, workflow_run_id=${workflowRunId}, status=${status}`);

    try {
        await handleFixCompletion(payload, res);
    } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        const errorStack = error instanceof Error ? error.stack : '';
        const fixJobId = payload?.fix_job_id;
        const job_id = fixJobId || 'unknown';

        const errorResponse = {
            status: HttpStatusCode.InternalServerError,
            message: 'Error processing fix completion callback',
            error: errorMessage,
            job_id: job_id,
            stacktrace: errorStack
        };

        logger.error(`[FIX_COMPLETED_ERROR] ${JSON.stringify(errorResponse)}`);

        if (!res.headersSent) {
            const statusCode = HttpStatusCode.InternalServerError;
            res.status(statusCode).json(errorResponse);
        }
    }
});

// Global Express error handler
expressApp.use((err, req, res, next) => {
    const errDetails = err.stack || err.message || String(err);
    logger.error(`Unhandled application error: ${JSON.stringify(errDetails)}`);

    // Avoid crashing user journeys
    const errorObj = {
        status: 500,
        message: 'Unexpected server error.',
        error: err
    };
    res.status(500).send(errorObj);
});

process.on('uncaughtException', (err) => {
    const errDetails = err.stack || String(err);
    logger.error(`Uncaught Exception: ${JSON.stringify(errDetails)}`);
    // DO NOT exit — keep server running
});

process.on('unhandledRejection', (reason, promise) => {
    const promiseStr = JSON.stringify(promise);
    const reasonStr = JSON.stringify(reason);
    logger.error(`Unhandled Rejection at: ${promiseStr}, reason: ${reasonStr}`);
    // Continue running
});

// Start the server
const appPort = appConfig().appPort;
const logLevel = appConfig().logLevel;
expressApp.listen(appPort, () => {
        logger.info(`GitHub server is running at: http://localhost:${appPort}`);
        logger.info(`System locale: ${process.env.LANG || process.env.LANGUAGE || process.env.LC_ALL || process.env.LC_MESSAGES || 'Not set'}`);
        logger.info(`Logging level set to ${logLevel}`);
    });
);

module.exports = expressApp;