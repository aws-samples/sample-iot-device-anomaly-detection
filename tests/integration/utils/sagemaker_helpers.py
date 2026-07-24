# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
SageMaker Helper Utilities for E2E Tests

Provides functions for managing SageMaker resources in tests.
"""


def get_sagemaker_resources_for_profile(sagemaker_client, profile_name: str) -> dict:
    """
    Get all SageMaker resources associated with a profile.

    Searches by the profile prefix (iot-anomaly-{profile_name}), which also
    covers per-behavior names (iot-anomaly-{profile_name}-{behavior_name}).

    Args:
        sagemaker_client: SageMaker boto3 client
        profile_name: Name of the security profile

    Returns:
        dict: Dictionary containing endpoint, endpoint_configs, and models info
    """
    # Prefix for searching this profile's SageMaker resources
    prefix = f"iot-anomaly-{profile_name}"[:63]

    resources = {
        'endpoint': None,
        'endpoint_configs': [],
        'models': []
    }

    # Check endpoints - search for any endpoint starting with the profile prefix
    try:
        paginator = sagemaker_client.get_paginator('list_endpoints')
        for page in paginator.paginate():
            for endpoint in page.get('Endpoints', []):
                endpoint_name = endpoint.get('EndpointName', '')
                if endpoint_name.startswith(prefix):
                    # Get detailed status
                    try:
                        response = sagemaker_client.describe_endpoint(EndpointName=endpoint_name)
                        resources['endpoint'] = {
                            'name': endpoint_name,
                            'status': response.get('EndpointStatus')
                        }
                        break  # Found an endpoint, stop searching
                    except sagemaker_client.exceptions.ClientError:
                        pass
    except Exception:
        pass

    # Check endpoint configs
    try:
        paginator = sagemaker_client.get_paginator('list_endpoint_configs')
        for page in paginator.paginate():
            for config in page.get('EndpointConfigs', []):
                config_name = config.get('EndpointConfigName', '')
                if config_name.startswith(prefix):
                    resources['endpoint_configs'].append(config_name)
    except Exception:
        pass

    # Check models
    try:
        paginator = sagemaker_client.get_paginator('list_models')
        for page in paginator.paginate():
            for model in page.get('Models', []):
                model_name = model.get('ModelName', '')
                if model_name.startswith(prefix):
                    resources['models'].append(model_name)
    except Exception:
        pass

    return resources
