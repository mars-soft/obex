import Foundation
import Obexcore

final class StreamAttemptState {
    private let lock = NSLock()
    private var resumed = false
    private var handle: ObexcoreStreamHandle?
    private var closed = false
    private var rejected = false
    private var connected = false
    private var terminalResult: (Bool, String)?
    private var lastEventId: String
    private var continuation: CheckedContinuation<(Bool, String), Never>?

    init(initialLastEventId: String) {
        self.lastEventId = initialLastEventId
    }

    func setContinuation(_ c: CheckedContinuation<(Bool, String), Never>) -> Bool {
        var immediateResult: (Bool, String)?
        lock.lock()
        if closed {
            if !resumed {
                resumed = true
                immediateResult = terminalResult ?? (false, "closed")
            }
        } else {
            continuation = c
        }
        lock.unlock()
        if let result = immediateResult {
            c.resume(returning: result)
            return false
        }
        return true
    }

    func setHandle(_ h: ObexcoreStreamHandle) {
        var shouldClose = false
        lock.lock()
        if closed {
            shouldClose = true
        } else {
            handle = h
        }
        lock.unlock()
        if shouldClose {
            h.close()
        }
    }

    func markRejected() {
        lock.lock()
        rejected = true
        lock.unlock()
    }

    func isRejected() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return rejected
    }

    func markConnected() {
        lock.lock()
        connected = true
        lock.unlock()
    }

    func wasConnected() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return connected
    }

    func updateLastEventId(_ id: String) {
        guard !id.isEmpty else { return }
        lock.lock()
        lastEventId = id
        lock.unlock()
    }

    func currentLastEventId() -> String {
        lock.lock()
        defer { lock.unlock() }
        return lastEventId
    }

    func closeAndFinish(fatal: Bool, message: String) {
        var toClose: ObexcoreStreamHandle?
        var toResume: CheckedContinuation<(Bool, String), Never>?
        lock.lock()
        closed = true
        if terminalResult == nil {
            terminalResult = (fatal, message)
        }
        toClose = handle
        handle = nil
        if !resumed, let cont = continuation {
            resumed = true
            toResume = cont
            continuation = nil
        }
        lock.unlock()
        toClose?.close()
        toResume?.resume(returning: (fatal, message))
    }
}
