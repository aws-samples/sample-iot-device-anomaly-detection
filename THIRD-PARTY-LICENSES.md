# Third-Party Licenses

IoT Device Anomaly Detection is released under the MIT-0 license and does not bundle any
third-party source code. The libraries below are installed at build/runtime via
`pip` (they are not redistributed in this repository) and are listed here for
attribution.

## Runtime (AWS Lambda / Amazon Managed Service for Apache Flink)

| Dependency | License |
|---|---|
| boto3 | Apache-2.0 |
| botocore | Apache-2.0 |
| aws-lambda-powertools | MIT-0 |
| aws-xray-sdk | Apache-2.0 |

## Examples and demo

| Dependency | License |
|---|---|
| requests | Apache-2.0 |
| awsiotsdk (AWS IoT Device SDK v2) | Apache-2.0 |
| awscrt | Apache-2.0 |

## Test-only

| Dependency | License |
|---|---|
| pytest | MIT |
| pytest-cov | MIT |
| moto | Apache-2.0 |
| hypothesis | MPL-2.0 |
