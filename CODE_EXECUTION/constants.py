# Module-level constants for the agent.

# Health check constants
HEALTHY_STATUS = {"status": "healthy"}
UNHEALTHY_STATUS = {"status": "unhealthy"}

TOOL_NAME = "itops_diag_ci_topology_resolver"
STEP = 2

# Warning raised whenever neither the CMDB API nor the dump fallback answered live.
CMDB_UNAVAILABLE = "CMDB_API_UNAVAILABLE"
# Warning raised when the exported dump answered instead of the live API.
CMDB_DUMP_WARNING = "CMDB_SOURCE_IS_DUMP_NOT_API"
# Warning raised when is_virtual had to be assumed because no CMDB source answered.
IS_VIRTUAL_ASSUMED = "IS_VIRTUAL_ASSUMED"

# RESOURCE_TYPE is resolved from the hostname prefix and CMDB virtual flag.
RESOURCE_TYPE_VIRTUAL = "VIRTUAL"
RESOURCE_TYPE_PHYSICAL = "PHYSICAL"
RESOURCE_TYPE_CLOUD = "CLOUD"
RESOURCE_TYPE_UNKNOWN = "UNKNOWN"

# Default used ONLY when neither the CMDB API nor the dump has a record for the host.
DEFAULT_ASSUME_IS_VIRTUAL = True

__all__ = [name for name, val in globals().items() if name.isupper()]
