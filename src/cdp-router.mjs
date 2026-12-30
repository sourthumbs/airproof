/**
 * Recursive non-flattened CDP child-target router & attachment drain helper.
 *
 * Supports arbitrary target nesting depth (page -> iframe/worker -> nested worker)
 * by wrapping outbound `Target.sendMessageToTarget` commands along the full
 * session path and recursively unwrapping inbound `Target.receivedMessageFromTarget`
 * envelopes, while failing closed (`onLimit('instrumentation')`) on protocol errors,
 * timeouts, or un-drained attachments at shutdown.
 */

export function mapTargetTypeToSource(targetType) {
  if (targetType === 'worker') return 'dedicated';
  if (targetType === 'shared_worker') return 'shared';
  if (targetType === 'service_worker') return 'service';
  if (targetType === 'iframe') return 'frame';
  return 'unknown';
}

export function createChildCdpRouter({
  sendRoot,
  onNetworkEvent,
  onLimit,
  ackTimeoutMs = 2000,
}) {
  let nextId = 1;
  const sessionSourceByPathKey = new Map(); // "sid1/sid2" -> sourceType
  const pendingReplies = new Map(); // "sid1/sid2:id" -> (msg) => void
  const pendingAttachments = new Set();

  const pathKey = (sessionPath) => sessionPath.join('/');

  /**
   * Build nested `Target.sendMessageToTarget` envelope for arbitrary depth.
   */
  const sendAlongPath = (sessionPath, method, params = {}) => {
    const leafId = nextId++;
    const fullKey = `${pathKey(sessionPath)}:${leafId}`;

    let envelope = { id: leafId, method, params };
    for (let i = sessionPath.length - 1; i >= 1; i--) {
      envelope = {
        id: nextId++,
        method: 'Target.sendMessageToTarget',
        params: {
          sessionId: sessionPath[i],
          message: JSON.stringify(envelope),
        },
      };
    }

    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        pendingReplies.delete(fullKey);
        reject(new Error(`CDP child timeout: ${method}`));
      }, ackTimeoutMs);

      pendingReplies.set(fullKey, (msg) => {
        clearTimeout(t);
        pendingReplies.delete(fullKey);
        if (msg.error) {
          const err = new Error(msg.error.message || `CDP child error: ${method}`);
          err.code = msg.error.code;
          reject(err);
        } else {
          resolve(msg.result);
        }
      });

      sendRoot('Target.sendMessageToTarget', {
        sessionId: sessionPath[0],
        message: JSON.stringify(envelope),
      }).catch((err) => {
        clearTimeout(t);
        pendingReplies.delete(fullKey);
        reject(err);
      });
    });
  };

  const attachTarget = (parentPath, sessionId, targetInfo, waitingForDebugger) => {
    if (!sessionId) return;
    const fullPath = [...parentPath, sessionId];
    const key = pathKey(fullPath);
    const sourceType = mapTargetTypeToSource(targetInfo?.type || '');
    sessionSourceByPathKey.set(key, sourceType);

    const task = (async () => {
      try {
        await sendAlongPath(fullPath, 'Network.enable');
        if (waitingForDebugger) {
          await sendAlongPath(fullPath, 'Runtime.runIfWaitingForDebugger');
        }
        try {
          await sendAlongPath(fullPath, 'Target.setAutoAttach', {
            autoAttach: true,
            waitForDebuggerOnStart: true,
            flatten: false,
          });
        } catch (subErr) {
          if (subErr?.code !== -32601) {
            onLimit('instrumentation');
          }
        }
      } catch {
        onLimit('instrumentation');
      }
    })();

    pendingAttachments.add(task);
    task.finally(() => pendingAttachments.delete(task));
  };

  const handleReceivedMessage = (parentPath, sessionId, rawMessage) => {
    const fullPath = [...parentPath, sessionId];
    const key = pathKey(fullPath);
    const sourceType = sessionSourceByPathKey.get(key) || 'unknown';
    let msg;
    try {
      msg = JSON.parse(rawMessage);
    } catch {
      onLimit('instrumentation');
      return;
    }

    if (msg.id !== undefined) {
      const cb = pendingReplies.get(`${key}:${msg.id}`);
      if (cb) cb(msg);
    }

    if (msg.method === 'Target.receivedMessageFromTarget' && msg.params?.sessionId && typeof msg.params?.message === 'string') {
      handleReceivedMessage(fullPath, msg.params.sessionId, msg.params.message);
      return;
    }

    if (msg.method === 'Target.attachedToTarget' && msg.params?.sessionId) {
      attachTarget(fullPath, msg.params.sessionId, msg.params.targetInfo, msg.params.waitingForDebugger);
      return;
    }

    if (msg.method && msg.method.startsWith('Network.')) {
      onNetworkEvent(`child:${key}`, sourceType, msg.method, msg.params || {});
    }
  };

  /**
   * Drain pending attachments in a loop until empty or deadline expires.
   * If any attachment remains outstanding at deadline, records `instrumentation`.
   */
  const drainAttachments = async (deadlineMs = 2000) => {
    const deadline = Date.now() + deadlineMs;
    while (pendingAttachments.size > 0) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        onLimit('instrumentation');
        return false;
      }
      const snapshot = [...pendingAttachments];
      await Promise.race([
        Promise.allSettled(snapshot),
        new Promise((r) => setTimeout(r, remaining)),
      ]);
      // Allow newly queued microtasks/attachments to register before re-checking
      await Promise.resolve();
      if (Date.now() >= deadline && pendingAttachments.size > 0) {
        onLimit('instrumentation');
        return false;
      }
    }
    return true;
  };

  return {
    attachTarget,
    handleReceivedMessage,
    drainAttachments,
    pendingAttachments,
    sendAlongPath,
  };
}

/**
 * Drain ALL active page/popup CDP routers AND any in-flight popup `wirePage()` initializations
 * together under ONE shared deadline until every set is simultaneously empty.
 * Records `instrumentation` if the shared deadline expires with work still pending.
 */
export async function drainAllRouters(routers, pendingPageInits, deadlineMs = 2000, onLimit = () => {}) {
  const deadline = Date.now() + deadlineMs;
  const collectPending = () => {
    const all = [...pendingPageInits];
    for (const r of routers) {
      for (const p of r.pendingAttachments) all.push(p);
    }
    return all;
  };

  while (true) {
    const pending = collectPending();
    if (pending.length === 0) return true;
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      onLimit('instrumentation');
      return false;
    }
    await Promise.race([Promise.allSettled(pending), new Promise((r) => setTimeout(r, remaining))]);
    await Promise.resolve();
    if (Date.now() >= deadline && collectPending().length > 0) {
      onLimit('instrumentation');
      return false;
    }
  }
}
