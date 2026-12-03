from __future__ import annotations

# the stride of the stand-in VPC of a branch when another branch already uses the sum of its targets
_COMPOSITE_VPC_STRIDE = 1 << 48


def composite_vpc(project, poss_addrs) -> int:
    """Get the stand-in VPC of a VM branch that is still running both targets.

    The stand-in VPC is the sum of the two targets. When another pair of targets already has this sum,
    we add a stride so that the blocks of the two branches do not share block IDs.
    """
    pair = tuple(sorted(poss_addrs))
    by_pair = project.__dict__.setdefault("composite_vpc_by_pair", {})
    label = by_pair.get(pair)
    if label is None:
        owners = project.__dict__.setdefault("composite_vpc_owners", {})
        label = sum(pair)
        while label in owners:
            label += _COMPOSITE_VPC_STRIDE
        owners[label] = pair
        by_pair[pair] = label
    project.composite_vpc_values.add(label)
    return label


def branch_arm_vpc(project, site, arm: bool, vpc) -> int:
    """Get the stand-in VPC of a block that one target of a VM branch runs before the jump handler of the branch.

    A VM branch that is split at its select runs both targets through the same handlers at the same VIP until
    the jump handler loads the target. The blocks need distinct IDs for each split site, target and VIP.
    The stand-in VPC lies a stride above the VIP.
    """
    key = ("arm", site, bool(arm), vpc)
    by_pair = project.__dict__.setdefault("composite_vpc_by_pair", {})
    label = by_pair.get(key)
    if label is None:
        owners = project.__dict__.setdefault("composite_vpc_owners", {})
        label = (vpc or 0) + _COMPOSITE_VPC_STRIDE
        while label in owners:
            label += _COMPOSITE_VPC_STRIDE
        owners[label] = key
        by_pair[key] = label
    project.composite_vpc_values.add(label)
    return label


def instance_vpc(project, addr, successors, vpc) -> int:
    """Get the stand-in VPC of the arrivals at block `addr` at VIP `vpc` that go to `successors` when the trace
    of the block goes elsewhere. The stand-in VPC lies a stride above the VIP."""
    key = ("inst", addr, frozenset(successors), vpc)
    by_pair = project.__dict__.setdefault("composite_vpc_by_pair", {})
    label = by_pair.get(key)
    if label is None:
        owners = project.__dict__.setdefault("composite_vpc_owners", {})
        label = vpc + _COMPOSITE_VPC_STRIDE
        while label in owners:
            label += _COMPOSITE_VPC_STRIDE
        owners[label] = key
        by_pair[key] = label
    project.composite_vpc_values.add(label)
    return label
