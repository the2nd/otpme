# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

class OTPmeException(Exception):
    pass

class AccessDenied(OTPmeException):
    pass

class PermissionDenied(OTPmeException):
    pass

class OverlapDetected(OTPmeException):
    pass

class LoopDetected(OTPmeException):
    pass

class JobNotStoppable(OTPmeException):
    pass

class JobNotReady(OTPmeException):
    """ A configuration management job we cannot run yet, but will. """
    pass

class AlreadyExists(OTPmeException):
    pass

class OTPAlreadyUsed(OTPmeException):
    """ The OTP was used by another request in the meantime, see
    Token._add_used_otp(). """
    pass

class AlreadyRunning(OTPmeException):
    pass

class AlreadyMaster(OTPmeException):
    pass

class AlreadyMounted(OTPmeException):
    pass

class NotConfigured(OTPmeException):
    pass

class NotRunning(OTPmeException):
    pass

class TimeoutReached(OTPmeException):
    pass

class SearchException(OTPmeException):
    pass

class SizeLimitExceeded(OTPmeException):
    pass

class ExitOnSignal(OTPmeException):
    pass

class InvalidOID(OTPmeException):
    pass

class UnknownOID(OTPmeException):
    pass

class UnknownUUID(OTPmeException):
    pass

class UnknownUser(OTPmeException):
    pass

class UnknownObject(OTPmeException):
    pass

class UnknownTemplate(OTPmeException):
    pass

class UnknownClass(OTPmeException):
    pass

class UnknownCommand(OTPmeException):
    pass

class UnknownLoginSession(OTPmeException):
    pass

class UnknownObjectType(OTPmeException):
    pass

class UnknownAccessgroup(OTPmeException):
    pass

class AlreadyLoggedIn(OTPmeException):
    pass

class NotLoggedIn(OTPmeException):
    pass

class AuthFailed(OTPmeException):
    pass

class RenegFailed(OTPmeException):
    pass

class RefreshFailed(OTPmeException):
    pass

class LogoutFailed(OTPmeException):
    pass

class AddressAlreadyInUse(OTPmeException):
    pass

class AddressAlreadyAssigned(OTPmeException):
    pass

class AlreadyRegistered(OTPmeException):
    pass

class NotInitialized(OTPmeException):
    pass

class AlreadyInitialized(OTPmeException):
    pass

class NoTagsMatch(OTPmeException):
    pass

class InvalidTag(OTPmeException):
    pass

class InvalidType(OTPmeException):
    pass

class InvalidPublicKey(OTPmeException):
    pass

class NoSignature(OTPmeException):
    pass

class FaultySignature(OTPmeException):
    pass

class SignatureRevoked(OTPmeException):
    pass

class CertAlreadyRevoked(OTPmeException):
    pass

class CertVerifyFailed(OTPmeException):
    pass

class EmptyTransaction(OTPmeException):
    pass

class NoMatch(OTPmeException):
    pass

class AlreadyConnected(OTPmeException):
    pass

class ConnectionRedirect(OTPmeException):
    pass

class ConnectionTimeout(OTPmeException):
    pass

class ConnectionQuit(OTPmeException):
    pass

class ServerQuit(ConnectionQuit):
    pass

class ClientQuit(ConnectionQuit):
    pass

class ConnectionHijacked(ConnectionQuit):
    """ A protocol handler has taken the connection over.

    Raised when a handler has stopped speaking the OTPme protocol on a
    connection and used the socket for something else -- racd splices
    two of them together and what travels is SSH. Nothing more may be
    written to such a connection: a closing frame after the handover
    would land in the middle of somebody else's protocol.
    """
    pass

class DaemonQuit(OTPmeException):
    pass

class DaemonReload(OTPmeException):
    pass

class CloseSocket(OTPmeException):
    pass

class QueueClosed(OTPmeException):
    pass

class NotFound(OTPmeException):
    pass

class VerificationFailed(OTPmeException):
    pass

class NoOfflineSessionFound(OTPmeException):
    pass

class HostDisabled(OTPmeException):
    pass

class SyncDisabled(OTPmeException):
    pass

# The peer site is in maintenance and hands out no objects now. A kind
# of SyncDisabled, so whatever passes that on passes this on as well;
# unlike it, it is over by itself.
class SiteMaintenance(SyncDisabled):
    pass

# The peer node knows no master node yet, see status_codes.NO_MASTER_NODE.
# A kind of PermissionDenied, as it was answered before, so whatever
# passes that on passes this on as well; unlike it, it is over by itself
# once the election is through.
class NoMasterNode(PermissionDenied):
    pass

class EncryptException(OTPmeException):
    pass

class DecryptException(OTPmeException):
    pass

class UnknownMasterNode(OTPmeException):
    pass

class MandatoryAttribute(OTPmeException):
    pass

class BackendUnavailable(OTPmeException):
    pass

class ObjectDeleted(OTPmeException):
    pass

class ObjectLocked(OTPmeException):
    pass

class MaintenanceMode(OTPmeException):
    pass

class ConfigDowngradeFailed(OTPmeException):
    pass

class LockWaitAbort(OTPmeException):
    pass

class LockWaitTimeout(OTPmeException):
    pass

class UnknownLock(OTPmeException):
    pass

class OTPmeTypeError(OTPmeException):
    pass

class PolicyException(OTPmeException):
    pass

class NotRegistered(OTPmeException):
    pass

class UnsupportedHashType(OTPmeException):
    pass

class UnsupportedEncodingType(OTPmeException):
    pass

class UnsupportedEncryptionType(OTPmeException):
    pass

class UnsupportedCompressionType(OTPmeException):
    pass

class LoginsLimited(OTPmeException):
    pass

class LimitReached(OTPmeException):
    pass

class SiteNotTrusted(OTPmeException):
    pass

class NoUnitFound(OTPmeException):
    pass

class ProcessingFailed(OTPmeException):
    pass

class ShowHelp(OTPmeException):
    pass

class OTPmeJobException(OTPmeException):
    pass

class MasterNodeElectionFailed(OTPmeException):
    pass

class NoClusterService(OTPmeException):
    pass

class ServiceShutdown(OTPmeException):
    pass

class MasterFailover(OTPmeException):
    pass

class MasterNodeWrite(OTPmeException):
    """ The peer will not take this object because it is the master node. """
    pass

class ClusterQuorum(OTPmeException):
    pass

class ClusterStatus(OTPmeException):
    pass

class NoSmartcardFound(OTPmeException):
    pass

class LoginInterfaceException(PolicyException):
    pass

class LockWaitAbortObjectDeleted(LockWaitAbort):
    pass

class SmartcardAuthFailed(AuthFailed):
    pass

class SOTPSigningRequired(AuthFailed):
    pass
