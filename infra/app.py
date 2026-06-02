#!/usr/bin/env python3
"""CDK app entry point for the parasyte-cloud-scanner serverless stack."""
import os

import aws_cdk as cdk

from parasyte_infra.parasyte_stack import ParasyteStack

app = cdk.App()

ParasyteStack(
    app,
    "ParasyteScannerStack",
    env=cdk.Environment(
        account=os.environ.get("CDK_DEFAULT_ACCOUNT"),
        region=os.environ.get("CDK_DEFAULT_REGION"),
    ),
    description="parasyte-cloud-scanner: serverless AWS security/cost/inventory scanner",
)

app.synth()
