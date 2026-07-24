# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - IoT Resource Manager

Manages IoT Thing, Thing Group, Certificate, and Policy lifecycle for examples.
Provides automatic tracking and cleanup of all created resources.

Usage:
    from utils.iot_resources import IoTResourceManager
    
    resources = IoTResourceManager()
    
    try:
        # Create real IoT resources with certificate
        thing_info = resources.create_thing_with_certificate("my-device-001")
        group_arn = resources.create_thing_group("my-device-group")
        resources.add_thing_to_group("my-device-001", "my-device-group")
        
        # Use the certificate for MQTT connections
        cert_path = thing_info['certPath']
        key_path = thing_info['keyPath']
        
        # Use the resources...
        
    finally:
        # Always cleanup created resources
        resources.cleanup()
"""

import json
import os
import tempfile
from typing import Dict, List, Optional

import boto3
import requests
from botocore.exceptions import ClientError


# Amazon Root CA1 URL for TLS certificate verification
AMAZON_ROOT_CA1_URL = "https://www.amazontrust.com/repository/AmazonRootCA1.pem"


# Default IoT policy for the example scripts. Each statement is scoped to
# the connecting Thing via the iot:Connection.Thing.ThingName policy
# variable (all helpers in this module attach certificates to Things, and
# all examples connect with client_id == thing name):
#   - iot:Connect only with a client ID equal to the attached Thing's name
#   - publish/receive only on this device's own topics: <prefix>/<thingName>/...
#   - subscribe only to this device's own topic filters
# Examples that need additional topics (e.g. device-to-device commands)
# pass an explicit policy_document instead - see 04_received_messages_monitoring.py.
DEFAULT_IOT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "iot:Connect"
            ],
            "Resource": "arn:aws:iot:*:*:client/${iot:Connection.Thing.ThingName}"
        },
        {
            "Effect": "Allow",
            "Action": [
                "iot:Publish",
                "iot:Receive"
            ],
            "Resource": [
                "arn:aws:iot:*:*:topic/*/${iot:Connection.Thing.ThingName}/*"
            ]
        },
        {
            "Effect": "Allow",
            "Action": [
                "iot:Subscribe"
            ],
            "Resource": [
                "arn:aws:iot:*:*:topicfilter/*/${iot:Connection.Thing.ThingName}/*"
            ]
        }
    ]
}


class IoTResourceManager:
    """
    Manages IoT Thing, Thing Group, Certificate, and Policy lifecycle for examples.
    
    This class provides methods to create IoT Things, Thing Groups, Certificates,
    and Policies. It tracks all created resources and provides cleanup functionality
    to delete all tracked resources in the correct order.
    
    The cleanup method should always be called in a finally block to
    ensure resources are deleted regardless of success or failure.
    
    Attributes:
        region: AWS region for IoT resources.
        account_id: AWS account ID for ARN construction.
    
    Example:
        >>> resources = IoTResourceManager()
        >>> try:
        ...     thing_info = resources.create_thing_with_certificate("pump-sensor-001")
        ...     group_arn = resources.create_thing_group("factory-sensors")
        ...     resources.add_thing_to_group("pump-sensor-001", "factory-sensors")
        ...     # Use thing_info['certPath'] and thing_info['keyPath'] for MQTT
        ... finally:
        ...     resources.cleanup()
    """
    
    def __init__(self, region: Optional[str] = None):
        """
        Initialize the IoT Resource Manager.
        
        Args:
            region: AWS region for IoT resources. Defaults to AWS_REGION
                   environment variable or 'us-west-2'.
        """
        self.region = region or os.environ.get('AWS_REGION', 'us-west-2')
        self.iot_client = boto3.client('iot', region_name=self.region)
        
        # Get account ID for ARN construction
        sts = boto3.client('sts', region_name=self.region,
                           endpoint_url=f"https://sts.{self.region}.amazonaws.com")
        self.account_id = sts.get_caller_identity()['Account']
        
        # Track created resources for cleanup
        self._created_things: List[str] = []
        self._created_groups: List[str] = []
        self._created_certificates: List[Dict] = []  # {certId, certArn, certPath, keyPath}
        self._created_policies: List[str] = []
        self._temp_files: List[str] = []  # Temporary certificate/key files
    
    def create_thing(self, thing_name: str) -> str:
        """
        Create an IoT Thing and return its ARN.
        
        If the thing already exists, returns the existing thing's ARN
        without raising an error.
        
        Args:
            thing_name: Name for the IoT Thing.
        
        Returns:
            The ARN of the created (or existing) IoT Thing.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> arn = resources.create_thing("temperature-sensor-001")
            >>> print(arn)
            arn:aws:iot:us-west-2:123456789012:thing/temperature-sensor-001
        """
        try:
            response = self.iot_client.create_thing(thingName=thing_name)
            self._created_things.append(thing_name)
            print(f"  ✓ Created IoT Thing: {thing_name}")
            return response['thingArn']
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceAlreadyExistsException':
                # Thing already exists, get its ARN
                response = self.iot_client.describe_thing(thingName=thing_name)
                print(f"  ℹ IoT Thing already exists: {thing_name}")
                # Track it for cleanup since we're using it
                if thing_name not in self._created_things:
                    self._created_things.append(thing_name)
                return response['thingArn']
            raise
    
    def create_thing_group(self, group_name: str) -> str:
        """
        Create an IoT Thing Group and return its ARN.
        
        If the thing group already exists, returns the existing group's ARN
        without raising an error.
        
        Args:
            group_name: Name for the IoT Thing Group.
        
        Returns:
            The ARN of the created (or existing) IoT Thing Group.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> arn = resources.create_thing_group("factory-floor-sensors")
            >>> print(arn)
            arn:aws:iot:us-west-2:123456789012:thinggroup/factory-floor-sensors
        """
        try:
            response = self.iot_client.create_thing_group(thingGroupName=group_name)
            self._created_groups.append(group_name)
            print(f"  ✓ Created IoT Thing Group: {group_name}")
            return response['thingGroupArn']
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceAlreadyExistsException':
                # Group already exists, get its ARN
                response = self.iot_client.describe_thing_group(thingGroupName=group_name)
                print(f"  ℹ IoT Thing Group already exists: {group_name}")
                # Track it for cleanup since we're using it
                if group_name not in self._created_groups:
                    self._created_groups.append(group_name)
                return response['thingGroupArn']
            raise
    
    def add_thing_to_group(self, thing_name: str, group_name: str) -> None:
        """
        Add a thing to a thing group.
        
        Args:
            thing_name: Name of the IoT Thing to add.
            group_name: Name of the IoT Thing Group.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> resources.create_thing("sensor-001")
            >>> resources.create_thing_group("sensors")
            >>> resources.add_thing_to_group("sensor-001", "sensors")
        """
        self.iot_client.add_thing_to_thing_group(
            thingGroupName=group_name,
            thingName=thing_name
        )
        print(f"  ✓ Added {thing_name} to group {group_name}")
    
    def create_certificate(self) -> Dict:
        """
        Create an X.509 certificate and save to temporary files.
        
        Creates a new certificate using iot.create_keys_and_certificate(),
        saves the certificate PEM and private key to temporary files,
        and tracks them for cleanup.
        
        Returns:
            Dict with keys:
                - certArn: ARN of the created certificate
                - certId: ID of the created certificate
                - certPath: Path to temporary certificate PEM file
                - keyPath: Path to temporary private key file
        
        Example:
            >>> resources = IoTResourceManager()
            >>> cert_info = resources.create_certificate()
            >>> print(cert_info['certPath'])
            /tmp/tmpXXXXXX_cert.pem
        """
        # Create certificate and keys
        response = self.iot_client.create_keys_and_certificate(setAsActive=True)
        
        cert_arn = response['certificateArn']
        cert_id = response['certificateId']
        cert_pem = response['certificatePem']
        private_key = response['keyPair']['PrivateKey']
        
        # Save certificate to temp file
        cert_fd, cert_path = tempfile.mkstemp(suffix='_cert.pem')
        with os.fdopen(cert_fd, 'w') as f:
            f.write(cert_pem)
        self._temp_files.append(cert_path)
        
        # Save private key to temp file
        key_fd, key_path = tempfile.mkstemp(suffix='_key.pem')
        with os.fdopen(key_fd, 'w') as f:
            f.write(private_key)
        self._temp_files.append(key_path)
        
        # Track certificate for cleanup
        cert_info = {
            'certArn': cert_arn,
            'certId': cert_id,
            'certPath': cert_path,
            'keyPath': key_path
        }
        self._created_certificates.append(cert_info)
        
        print(f"  ✓ Created certificate: {cert_id[:8]}...")
        
        return cert_info
    
    def create_policy(self, policy_name: str, policy_document: Dict) -> str:
        """
        Create an IoT policy and return its ARN.
        
        If the policy already exists, returns the existing policy's ARN
        without raising an error.
        
        Args:
            policy_name: Name for the IoT policy.
            policy_document: Policy document as a dictionary.
        
        Returns:
            The ARN of the created (or existing) IoT policy.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> from utils.iot_resources import DEFAULT_IOT_POLICY
            >>> arn = resources.create_policy("my-device-policy", DEFAULT_IOT_POLICY)
            >>> print(arn)
            arn:aws:iot:us-west-2:123456789012:policy/my-device-policy
        """
        try:
            response = self.iot_client.create_policy(
                policyName=policy_name,
                policyDocument=json.dumps(policy_document)
            )
            self._created_policies.append(policy_name)
            print(f"  ✓ Created IoT Policy: {policy_name}")
            return response['policyArn']
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceAlreadyExistsException':
                # Policy already exists, get its ARN
                response = self.iot_client.get_policy(policyName=policy_name)
                print(f"  ℹ IoT Policy already exists: {policy_name}")
                # Track it for cleanup since we're using it
                if policy_name not in self._created_policies:
                    self._created_policies.append(policy_name)
                return response['policyArn']
            raise
    
    def create_restricted_policy(
        self,
        policy_name: str,
        allowed_topics: List[str],
        denied_topics: List[str]
    ) -> str:
        """
        Create a policy that allows some topics and denies others.
        
        This method creates an IoT policy with explicit Allow and Deny statements,
        used for demonstrating auth_failures metric when a device tries to publish
        to a denied topic.
        
        The policy structure:
        1. Allows iot:Connect to all resources
        2. Allows iot:Publish to the allowed_topics
        3. Explicitly Denies iot:Publish to the denied_topics
        
        Args:
            policy_name: Name for the IoT policy.
            allowed_topics: List of topic patterns to allow publishing to.
            denied_topics: List of topic patterns to explicitly deny publishing to.
        
        Returns:
            The ARN of the created IoT policy.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> arn = resources.create_restricted_policy(
            ...     "restricted-policy",
            ...     allowed_topics=["sensors/temperature"],
            ...     denied_topics=["admin/commands"]
            ... )
            >>> # Device can publish to sensors/temperature but not admin/commands
        """
        # Build allowed topic ARNs
        allowed_topic_arns = [
            f"arn:aws:iot:*:*:topic/{topic}" for topic in allowed_topics
        ]
        
        # Build denied topic ARNs
        denied_topic_arns = [
            f"arn:aws:iot:*:*:topic/{topic}" for topic in denied_topics
        ]
        
        # Create policy document with Allow and Deny statements.
        # iot:Connect is scoped to the attached Thing's name (see
        # DEFAULT_IOT_POLICY note); callers attach the certificate to a
        # Thing and connect with client_id == thing name.
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iot:Connect"],
                    "Resource": "arn:aws:iot:*:*:client/${iot:Connection.Thing.ThingName}"
                },
                {
                    "Effect": "Allow",
                    "Action": ["iot:Publish"],
                    "Resource": allowed_topic_arns
                },
                {
                    "Effect": "Deny",
                    "Action": ["iot:Publish"],
                    "Resource": denied_topic_arns
                }
            ]
        }
        
        return self.create_policy(policy_name, policy_document)

    def attach_certificate_to_thing(self, cert_arn: str, thing_name: str) -> None:
        """
        Attach a certificate to an IoT Thing.
        
        Args:
            cert_arn: ARN of the certificate to attach.
            thing_name: Name of the IoT Thing.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> resources.create_thing("my-device")
            >>> cert_info = resources.create_certificate()
            >>> resources.attach_certificate_to_thing(cert_info['certArn'], "my-device")
        """
        self.iot_client.attach_thing_principal(
            thingName=thing_name,
            principal=cert_arn
        )
        print(f"  ✓ Attached certificate to thing: {thing_name}")
    
    def attach_policy_to_certificate(self, policy_name: str, cert_arn: str) -> None:
        """
        Attach an IoT policy to a certificate.
        
        Args:
            policy_name: Name of the IoT policy.
            cert_arn: ARN of the certificate.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> cert_info = resources.create_certificate()
            >>> resources.create_policy("my-policy", DEFAULT_IOT_POLICY)
            >>> resources.attach_policy_to_certificate("my-policy", cert_info['certArn'])
        """
        self.iot_client.attach_policy(
            policyName=policy_name,
            target=cert_arn
        )
        print(f"  ✓ Attached policy {policy_name} to certificate")
    
    def create_thing_with_certificate(
        self,
        thing_name: str,
        policy_document: Optional[Dict] = None
    ) -> Dict:
        """
        Create an IoT Thing with certificate and policy in one call.
        
        This convenience method creates a complete IoT Thing setup:
        1. Creates the IoT Thing
        2. Creates an X.509 certificate
        3. Creates an IoT policy (uses DEFAULT_IOT_POLICY if none provided)
        4. Attaches the certificate to the thing
        5. Attaches the policy to the certificate
        
        All created resources are tracked for cleanup.
        
        Args:
            thing_name: Name for the IoT Thing.
            policy_document: Optional policy document. If not provided,
                           DEFAULT_IOT_POLICY is used which grants standard
                           MQTT permissions (connect, publish, subscribe).
        
        Returns:
            Dict with keys:
                - thingArn: ARN of the created IoT Thing
                - thingName: Name of the created IoT Thing
                - certArn: ARN of the created certificate
                - certId: ID of the created certificate
                - certPath: Path to temporary certificate PEM file
                - keyPath: Path to temporary private key file
                - policyName: Name of the created IoT policy
        
        Example:
            >>> resources = IoTResourceManager()
            >>> try:
            ...     thing_info = resources.create_thing_with_certificate("my-device-001")
            ...     print(f"Thing ARN: {thing_info['thingArn']}")
            ...     print(f"Cert path: {thing_info['certPath']}")
            ...     # Use thing_info['certPath'] and thing_info['keyPath'] for MQTT
            ... finally:
            ...     resources.cleanup()
        """
        # Use default policy if none provided
        if policy_document is None:
            policy_document = DEFAULT_IOT_POLICY
        
        # Generate policy name based on thing name
        policy_name = f"{thing_name}-policy"
        
        # 1. Create the IoT Thing
        thing_arn = self.create_thing(thing_name)
        
        # 2. Create the certificate
        cert_info = self.create_certificate()
        
        # 3. Create the policy
        self.create_policy(policy_name, policy_document)
        
        # 4. Attach certificate to thing
        self.attach_certificate_to_thing(cert_info['certArn'], thing_name)
        
        # 5. Attach policy to certificate
        self.attach_policy_to_certificate(policy_name, cert_info['certArn'])
        
        # Return complete resource info
        return {
            'thingArn': thing_arn,
            'thingName': thing_name,
            'certArn': cert_info['certArn'],
            'certId': cert_info['certId'],
            'certPath': cert_info['certPath'],
            'keyPath': cert_info['keyPath'],
            'policyName': policy_name
        }
    
    def download_root_ca(self) -> str:
        """
        Download Amazon Root CA1 certificate to a temporary file.
        
        Downloads the Amazon Root CA1 certificate from Amazon Trust Services
        and saves it to a temporary file. The file is tracked for cleanup.
        
        This CA certificate is required for TLS connections to AWS IoT Core
        when using certificate-based authentication.
        
        Returns:
            Path to the temporary file containing the CA certificate.
        
        Raises:
            requests.RequestException: If the download fails.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> try:
            ...     ca_path = resources.download_root_ca()
            ...     print(f"CA certificate saved to: {ca_path}")
            ...     # Use ca_path for MQTT TLS configuration
            ... finally:
            ...     resources.cleanup()
        """
        # Download the Amazon Root CA1 certificate
        response = requests.get(AMAZON_ROOT_CA1_URL, timeout=30)
        response.raise_for_status()
        
        # Save to temporary file
        ca_fd, ca_path = tempfile.mkstemp(suffix='_ca.pem')
        with os.fdopen(ca_fd, 'w') as f:
            f.write(response.text)
        
        # Track file for cleanup
        self._temp_files.append(ca_path)
        
        print(f"  ✓ Downloaded Amazon Root CA1 to: {ca_path}")
        
        return ca_path
    
    def cleanup(self) -> None:
        """
        Delete all created resources in the correct order.
        
        This method should be called in a finally block to ensure
        cleanup occurs regardless of success or failure.
        
        Resources are deleted in the correct dependency order:
        1. Detach certificates from things
        2. Detach policies from certificates
        3. Deactivate and delete certificates
        4. Delete policies
        5. Delete things
        6. Delete thing groups
        7. Delete temporary certificate/key/CA files
        
        Errors during cleanup are logged but do not raise exceptions,
        ensuring all resources have a chance to be cleaned up.
        
        Example:
            >>> resources = IoTResourceManager()
            >>> try:
            ...     thing_info = resources.create_thing_with_certificate("test-device")
            ...     # Do work...
            ... finally:
            ...     resources.cleanup()
        """
        errors = []
        
        # Step 1: Detach certificates from things
        for cert_info in self._created_certificates:
            cert_arn = cert_info['certArn']
            for thing_name in self._created_things:
                try:
                    self.iot_client.detach_thing_principal(
                        thingName=thing_name,
                        principal=cert_arn
                    )
                    print(f"  ✓ Detached certificate from thing: {thing_name}")
                except ClientError as e:
                    if e.response['Error']['Code'] == 'ResourceNotFoundException':
                        # Already detached or doesn't exist, that's fine
                        pass
                    else:
                        errors.append(f"Failed to detach cert from {thing_name}: {e}")
                except Exception as e:
                    errors.append(f"Failed to detach cert from {thing_name}: {e}")
        
        # Step 2: Detach policies from certificates
        for policy_name in self._created_policies:
            for cert_info in self._created_certificates:
                cert_arn = cert_info['certArn']
                try:
                    self.iot_client.detach_policy(
                        policyName=policy_name,
                        target=cert_arn
                    )
                    print(f"  ✓ Detached policy {policy_name} from certificate")
                except ClientError as e:
                    if e.response['Error']['Code'] == 'ResourceNotFoundException':
                        # Already detached or doesn't exist, that's fine
                        pass
                    else:
                        errors.append(f"Failed to detach policy {policy_name}: {e}")
                except Exception as e:
                    errors.append(f"Failed to detach policy {policy_name}: {e}")
        
        # Step 3: Deactivate and delete certificates
        for cert_info in self._created_certificates:
            cert_id = cert_info['certId']
            try:
                # Deactivate certificate first (required before deletion)
                self.iot_client.update_certificate(
                    certificateId=cert_id,
                    newStatus='INACTIVE'
                )
                print(f"  ✓ Deactivated certificate: {cert_id[:8]}...")
            except ClientError as e:
                if e.response['Error']['Code'] == 'ResourceNotFoundException':
                    # Already deleted, skip deletion step
                    print(f"  ℹ Certificate already deleted: {cert_id[:8]}...")
                    continue
                else:
                    errors.append(f"Failed to deactivate certificate {cert_id[:8]}...: {e}")
                    # Try to delete anyway
            except Exception as e:
                errors.append(f"Failed to deactivate certificate {cert_id[:8]}...: {e}")
            
            # Delete the certificate
            try:
                self.iot_client.delete_certificate(certificateId=cert_id)
                print(f"  ✓ Deleted certificate: {cert_id[:8]}...")
            except ClientError as e:
                if e.response['Error']['Code'] == 'ResourceNotFoundException':
                    print(f"  ℹ Certificate already deleted: {cert_id[:8]}...")
                else:
                    errors.append(f"Failed to delete certificate {cert_id[:8]}...: {e}")
            except Exception as e:
                errors.append(f"Failed to delete certificate {cert_id[:8]}...: {e}")
        
        # Step 4: Delete policies
        for policy_name in self._created_policies:
            try:
                self.iot_client.delete_policy(policyName=policy_name)
                print(f"  ✓ Deleted IoT Policy: {policy_name}")
            except ClientError as e:
                if e.response['Error']['Code'] == 'ResourceNotFoundException':
                    print(f"  ℹ IoT Policy already deleted: {policy_name}")
                else:
                    errors.append(f"Failed to delete policy {policy_name}: {e}")
            except Exception as e:
                errors.append(f"Failed to delete policy {policy_name}: {e}")
        
        # Step 5: Delete things
        for thing_name in self._created_things:
            try:
                self.iot_client.delete_thing(thingName=thing_name)
                print(f"  ✓ Deleted IoT Thing: {thing_name}")
            except ClientError as e:
                if e.response['Error']['Code'] == 'ResourceNotFoundException':
                    print(f"  ℹ IoT Thing already deleted: {thing_name}")
                else:
                    errors.append(f"Failed to delete thing {thing_name}: {e}")
            except Exception as e:
                errors.append(f"Failed to delete thing {thing_name}: {e}")
        
        # Step 6: Delete thing groups
        for group_name in self._created_groups:
            try:
                self.iot_client.delete_thing_group(thingGroupName=group_name)
                print(f"  ✓ Deleted IoT Thing Group: {group_name}")
            except ClientError as e:
                if e.response['Error']['Code'] == 'ResourceNotFoundException':
                    print(f"  ℹ IoT Thing Group already deleted: {group_name}")
                else:
                    errors.append(f"Failed to delete group {group_name}: {e}")
            except Exception as e:
                errors.append(f"Failed to delete group {group_name}: {e}")
        
        # Step 7: Delete temporary certificate/key/CA files
        for file_path in self._temp_files:
            try:
                if os.path.exists(file_path):
                    os.remove(file_path)
                    print(f"  ✓ Deleted temp file: {file_path}")
            except Exception as e:
                errors.append(f"Failed to delete temp file {file_path}: {e}")
        
        # Clear all tracking lists
        self._created_things.clear()
        self._created_groups.clear()
        self._created_certificates.clear()
        self._created_policies.clear()
        self._temp_files.clear()
        
        # Report any errors that occurred during cleanup
        if errors:
            print("  ⚠️ Some cleanup errors occurred:")
            for error in errors:
                print(f"    - {error}")
    
    @property
    def created_things(self) -> List[str]:
        """Return list of created thing names (read-only copy)."""
        return list(self._created_things)
    
    @property
    def created_groups(self) -> List[str]:
        """Return list of created group names (read-only copy)."""
        return list(self._created_groups)
    
    @property
    def created_certificates(self) -> List[Dict]:
        """Return list of created certificate info dicts (read-only copy)."""
        return list(self._created_certificates)
    
    @property
    def created_policies(self) -> List[str]:
        """Return list of created policy names (read-only copy)."""
        return list(self._created_policies)
    
    @property
    def temp_files(self) -> List[str]:
        """Return list of temporary file paths (read-only copy)."""
        return list(self._temp_files)
