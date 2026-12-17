class ContractError(Exception):
    """An upstream source no longer matches the shape we depend on, or its data failed a sanity check."""


class FetchError(Exception):
    """A source could not be downloaded."""
