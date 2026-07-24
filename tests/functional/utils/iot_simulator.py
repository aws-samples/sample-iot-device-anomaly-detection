# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Simulator for Functional Tests

Simulates IoT devices publishing MQTT messages to AWS IoT Core.
"""
import os
import json
import time
import random
import threading
import tempfile
import boto3
from datetime import datetime, timezone
from awscrt import io, mqtt, auth
from awsiot import mqtt_connection_builder


# Restrictive IoT policy for auth_failures testing
# Only allows publishing to device/{thingName}/* topics
AUTH_TEST_POLICY_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": "iot:Connect",
            "Resource": "*"
        },
        {
            "Effect": "Allow",
            "Action": "iot:Publish",
            "Resource": "arn:aws:iot:*:*:topic/device/${iot:Connection.Thing.ThingName}/*"
        },
        {
            "Effect": "Allow",
            "Action": "iot:Subscribe",
            "Resource": "arn:aws:iot:*:*:topicfilter/device/${iot:Connection.Thing.ThingName}/*"
        },
        {
            "Effect": "Allow",
            "Action": "iot:Receive",
            "Resource": "arn:aws:iot:*:*:topic/device/${iot:Connection.Thing.ThingName}/*"
        }
    ]
}


class IoTDeviceSimulator:
    """
    Simulates IoT devices publishing MQTT messages to AWS IoT Core.
    
    Handles IoT Core authentication, connection management, and provides
    methods to publish messages and wait for Flink to process them.
    """
    
    def __init__(self, region: str = 'us-west-2', endpoint: str = None):
        """Initialize the IoT device simulator."""
        self.region = os.environ.get('AWS_REGION', region)
        self.iot_client = boto3.client('iot', region_name=self.region)
        
        if endpoint is None:
            response = self.iot_client.describe_endpoint(endpointType='iot:Data-ATS')
            self.endpoint = response['endpointAddress']
        else:
            self.endpoint = endpoint
        
        print(f"IoT Simulator initialized")
        print(f"  Region: {self.region}")
        print(f"  Endpoint: {self.endpoint}")
    
    def _create_mqtt_connection(self, device_id: str) -> mqtt.Connection:
        """Create an MQTT connection for a simulated device."""
        event_loop_group = io.EventLoopGroup(1)
        host_resolver = io.DefaultHostResolver(event_loop_group)
        client_bootstrap = io.ClientBootstrap(event_loop_group, host_resolver)
        
        credentials_provider = auth.AwsCredentialsProvider.new_default_chain(client_bootstrap)
        
        mqtt_connection = mqtt_connection_builder.websockets_with_default_aws_signing(
            endpoint=self.endpoint,
            client_bootstrap=client_bootstrap,
            region=self.region,
            credentials_provider=credentials_provider,
            client_id=device_id,
            clean_session=False,
            keep_alive_secs=30
        )
        
        return mqtt_connection
    
    def publish_messages(
        self,
        device_id: str,
        num_messages: int = 10,
        topic_prefix: str = "devices",
        message_size: int = 256,
        delay_ms: int = 100
    ) -> int:
        """Publish a series of MQTT messages from a simulated device."""
        mqtt_connection = self._create_mqtt_connection(device_id)
        
        try:
            print(f"\nConnecting device: {device_id}")
            connect_future = mqtt_connection.connect()
            connect_future.result()
            print(f"  ✓ Connected")
            
            topic = f"{topic_prefix}/{device_id}/data"
            published = 0
            
            print(f"  Publishing {num_messages} messages to topic: {topic}")
            
            pending = []
            for i in range(num_messages):
                payload = {
                    "deviceId": device_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sequence": i,
                    "temperature": 20.0 + random.uniform(-5, 5),
                    "humidity": 50.0 + random.uniform(-10, 10),
                    "pressure": 1013.25 + random.uniform(-5, 5),
                    "padding": "x" * max(0, message_size - 200)
                }
                
                # QoS 1: keep the PUBACK future and await it below, so no in-flight
                # publish is dropped when the connection closes after the loop.
                pub_future, _ = mqtt_connection.publish(
                    topic=topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                pending.append(pub_future)
                
                if (i + 1) % 10 == 0:
                    print(f"    Progress: {i + 1}/{num_messages}")
                
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            for f in pending:
                f.result(timeout=15)
                published += 1
            
            print(f"  ✓ Published {published} messages (all PUBACKs received)")
            return published
            
        finally:
            print(f"  Disconnecting...")
            disconnect_future = mqtt_connection.disconnect()
            disconnect_future.result()
            print(f"  ✓ Disconnected")
    
    def publish_commands_to_device(
        self,
        device_id: str,
        num_messages: int = 10,
        message_size: int = 256,
        delay_ms: int = 100
    ) -> int:
        """
        Publish messages to a device's commands topic to generate 'received_message' events.
        
        This simulates a backend sending commands to a device, which triggers the
        ReceivedRule IoT rule and generates messagesReceived/bytesReceived metrics.
        
        Topic pattern: devices/{deviceId}/commands
        """
        # Use a different client ID to simulate a backend service
        sender_id = f"backend-{device_id[:8]}"
        mqtt_connection = self._create_mqtt_connection(sender_id)
        
        try:
            print(f"\nConnecting sender: {sender_id}")
            connect_future = mqtt_connection.connect()
            connect_future.result()
            print(f"  ✓ Connected")
            
            # Publish to the device's commands topic
            topic = f"devices/{device_id}/commands"
            published = 0
            
            print(f"  Publishing {num_messages} commands to topic: {topic}")
            
            pending = []
            for i in range(num_messages):
                payload = {
                    "command": "update",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sequence": i,
                    "data": "x" * max(0, message_size - 100)
                }
                
                # QoS 1: await the PUBACK below so no command is dropped on disconnect.
                pub_future, _ = mqtt_connection.publish(
                    topic=topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                pending.append(pub_future)
                
                if (i + 1) % 10 == 0:
                    print(f"    Progress: {i + 1}/{num_messages}")
                
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            for f in pending:
                f.result(timeout=15)
                published += 1
            
            print(f"  ✓ Published {published} commands (generates messagesReceived)")
            return published
            
        finally:
            print(f"  Disconnecting sender...")
            disconnect_future = mqtt_connection.disconnect()
            disconnect_future.result()
            print(f"  ✓ Disconnected")
    
    def generate_connection_events(
        self,
        device_id: str,
        num_connections: int = 5,
        delay_ms: int = 500
    ) -> int:
        """
        Generate connection/disconnection events by repeatedly connecting and disconnecting.
        
        This triggers the LifecycleRule IoT rule and generates connectionAttempts/disconnects metrics.
        """
        print(f"\nGenerating {num_connections} connection cycles for device: {device_id}")
        
        for i in range(num_connections):
            mqtt_connection = self._create_mqtt_connection(device_id)
            
            try:
                # Connect
                connect_future = mqtt_connection.connect()
                connect_future.result()
                
                # Small delay to ensure event is captured
                time.sleep(delay_ms / 1000.0)
                
                # Disconnect
                disconnect_future = mqtt_connection.disconnect()
                disconnect_future.result()
                
                if (i + 1) % 5 == 0:
                    print(f"    Progress: {i + 1}/{num_connections} cycles")
                
            except Exception as e:
                print(f"    Warning: Connection cycle {i+1} failed: {e}")
        
        print(f"  ✓ Completed {num_connections} connection cycles")
        return num_connections
    
    def wait_for_metrics(
        self,
        device_id: str,
        timeout_seconds: int = 360,
        poll_interval: int = 15
    ) -> bool:
        """
        Wait for Flink to process events and write metrics to DynamoDB.
        """
        dynamodb = boto3.resource('dynamodb', region_name=self.region)
        metrics_table = dynamodb.Table('iot-device-anomaly-detection-metrics')
        
        print(f"\nWaiting for Flink to process events...")
        print(f"  Device: {device_id}")
        print(f"  Timeout: {timeout_seconds}s ({timeout_seconds // 60} minutes)")
        print(f"  Note: Flink uses 5-minute windows, first results take ~5.5 minutes")
        
        elapsed = 0
        while elapsed < timeout_seconds:
            time.sleep(poll_interval)
            elapsed += poll_interval
            
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                Limit=1
            )
            
            if response.get('Items'):
                print(f"  ✓ Metrics found after {elapsed} seconds!")
                return True
            else:
                print(f"    No metrics yet ({elapsed}s elapsed)...")
        
        print(f"  ✗ Timeout: No metrics found after {timeout_seconds} seconds")
        return False

    # =========================================================================
    # IoT Core Thing and Thing Group Management
    # =========================================================================
    
    def create_thing(self, thing_name: str) -> dict:
        """
        Create an IoT thing in AWS IoT Core.
        
        Args:
            thing_name: Name of the thing to create
            
        Returns:
            Response from IoT Core create_thing API
        """
        print(f"  Creating IoT thing: {thing_name}")
        try:
            response = self.iot_client.create_thing(thingName=thing_name)
            print(f"    ✓ Created thing: {thing_name}")
            return response
        except self.iot_client.exceptions.ResourceAlreadyExistsException:
            print(f"    ⚠ Thing already exists: {thing_name}")
            return self.iot_client.describe_thing(thingName=thing_name)
    
    def delete_thing(self, thing_name: str) -> None:
        """
        Delete an IoT thing from AWS IoT Core.
        
        Also removes the device from the device_groups_table.
        
        Args:
            thing_name: Name of the thing to delete
        """
        print(f"  Deleting IoT thing: {thing_name}")
        try:
            self.iot_client.delete_thing(thingName=thing_name)
            print(f"    ✓ Deleted thing: {thing_name} from IoT Core")
            
            # Remove from device_groups_table
            self._delete_device_from_groups_table(thing_name)
            
        except self.iot_client.exceptions.ResourceNotFoundException:
            print(f"    ⚠ Thing not found: {thing_name}")
        except Exception as e:
            print(f"    ✗ Failed to delete thing: {e}")
    
    def _delete_device_from_groups_table(self, thing_name: str) -> None:
        """
        Remove device from device_groups_table.
        
        Args:
            thing_name: Name of the thing to remove
        """
        try:
            dynamodb = boto3.resource('dynamodb', region_name=self.region)
            device_groups_table = dynamodb.Table('iot-device-anomaly-detection-device-groups')
            device_groups_table.delete_item(Key={'deviceId': thing_name})
            print(f"    ✓ Removed {thing_name} from device_groups_table")
        except Exception as e:
            print(f"    ⚠ Failed to remove device from groups table: {e}")
    
    def create_thing_group(self, group_name: str) -> dict:
        """
        Create an IoT thing group in AWS IoT Core.
        
        Args:
            group_name: Name of the thing group to create
            
        Returns:
            Response from IoT Core create_thing_group API
        """
        print(f"  Creating IoT thing group: {group_name}")
        try:
            response = self.iot_client.create_thing_group(thingGroupName=group_name)
            print(f"    ✓ Created thing group: {group_name}")
            return response
        except self.iot_client.exceptions.ResourceAlreadyExistsException:
            print(f"    ⚠ Thing group already exists: {group_name}")
            return self.iot_client.describe_thing_group(thingGroupName=group_name)
    
    def delete_thing_group(self, group_name: str) -> None:
        """
        Delete an IoT thing group from AWS IoT Core.
        
        Args:
            group_name: Name of the thing group to delete
        """
        print(f"  Deleting IoT thing group: {group_name}")
        try:
            self.iot_client.delete_thing_group(thingGroupName=group_name)
            print(f"    ✓ Deleted thing group: {group_name}")
        except self.iot_client.exceptions.ResourceNotFoundException:
            print(f"    ⚠ Thing group not found: {group_name}")
        except Exception as e:
            print(f"    ✗ Failed to delete thing group: {e}")
    
    def add_thing_to_group(self, thing_name: str, group_name: str) -> None:
        """
        Add an IoT thing to a thing group.
        
        Also syncs the device-to-group mapping to the device_groups_table
        for the analyzer Lambda to resolve profiles correctly.
        
        Args:
            thing_name: Name of the thing to add
            group_name: Name of the thing group
        """
        print(f"  Adding {thing_name} to group {group_name}")
        try:
            self.iot_client.add_thing_to_thing_group(
                thingGroupName=group_name,
                thingName=thing_name
            )
            print(f"    ✓ Added {thing_name} to {group_name} in IoT Core")
            
            # Sync to device_groups_table for analyzer Lambda
            self._sync_device_groups(thing_name)
            
        except Exception as e:
            print(f"    ✗ Failed to add thing to group: {e}")
            raise
    
    def _sync_device_groups(self, thing_name: str) -> None:
        """
        Sync device-to-group mapping by invoking the GroupSync Lambda.
        
        This invokes the deployed Lambda function which handles the sync
        logic, rather than duplicating it here.
        
        Args:
            thing_name: Name of the thing to sync
        """
        try:
            lambda_client = boto3.client('lambda', region_name=self.region)
            
            # Simulate an EventBridge event for thing added to group
            event = {
                'source': 'aws.iot',
                'detail-type': 'Thing Added To Thing Group',
                'detail': {
                    'thingName': thing_name
                }
            }
            
            response = lambda_client.invoke(
                FunctionName='iot-device-anomaly-detection-group-sync',
                InvocationType='RequestResponse',
                Payload=json.dumps(event)
            )
            
            # Check response
            payload = json.loads(response['Payload'].read())
            if response.get('StatusCode') == 200:
                body = payload.get('body', {})
                result = body.get('result', {})
                group_count = result.get('groupCount', 0)
                print(f"    ✓ Synced {thing_name} via GroupSync Lambda ({group_count} groups)")
            else:
                print(f"    ⚠ GroupSync Lambda returned status {response.get('StatusCode')}")
            
        except Exception as e:
            print(f"    ⚠ Failed to invoke GroupSync Lambda: {e}")
    
    def remove_thing_from_group(self, thing_name: str, group_name: str) -> None:
        """
        Remove an IoT thing from a thing group.
        
        Also updates the device-to-group mapping in the device_groups_table.
        
        Args:
            thing_name: Name of the thing to remove
            group_name: Name of the thing group
        """
        print(f"  Removing {thing_name} from group {group_name}")
        try:
            self.iot_client.remove_thing_from_thing_group(
                thingGroupName=group_name,
                thingName=thing_name
            )
            print(f"    ✓ Removed {thing_name} from {group_name} in IoT Core")
            
            # Sync to device_groups_table for analyzer Lambda
            self._sync_device_groups(thing_name)
            
        except Exception as e:
            print(f"    ✗ Failed to remove thing from group: {e}")
    
    # =========================================================================
    # Authorization Failure Generation
    # =========================================================================
    
    def generate_auth_failures(
        self,
        device_id: str,
        num_failures: int = 5,
        delay_ms: int = 1000
    ) -> int:
        """
        Generate authorization failures by attempting to publish to unauthorized topics.
        
        This simulates a device attempting to publish to topics outside its IoT policy,
        which triggers authorization failure events in IoT Core.
        
        Note: The MQTT publish call succeeds locally, but IoT Core rejects the message
        and logs an authorization failure. This is the standard way to test auth failures.
        
        Args:
            device_id: Device ID to use for the connection
            num_failures: Number of unauthorized publish attempts
            delay_ms: Delay between attempts in milliseconds
            
        Returns:
            Number of unauthorized publish attempts made
        """
        # Topics that should be denied by standard IoT policies
        # Standard policies typically allow: devices/{deviceId}/* or similar
        unauthorized_topics = [
            "system/config",
            "admin/commands",
            "root/sensitive",
            "$aws/things/other-device/shadow/update",
            "production/critical/data",
            "internal/secrets",
            "management/control",
            "restricted/zone",
        ]
        
        mqtt_connection = self._create_mqtt_connection(device_id)
        
        try:
            print(f"\nGenerating {num_failures} authorization failures for device: {device_id}")
            print(f"  Note: Publishing to unauthorized topics to trigger auth failures")
            
            connect_future = mqtt_connection.connect()
            connect_future.result()
            print(f"  ✓ Connected")
            
            attempts = 0
            for i in range(num_failures):
                topic = unauthorized_topics[i % len(unauthorized_topics)]
                
                payload = {
                    "deviceId": device_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "test": "auth_failure_test",
                    "attempt": i + 1
                }
                
                print(f"    Attempt {i + 1}/{num_failures}: Publishing to '{topic}'")
                
                try:
                    # The publish succeeds locally but IoT Core will reject it
                    # and log an authorization failure
                    mqtt_connection.publish(
                        topic=topic,
                        payload=json.dumps(payload),
                        qos=mqtt.QoS.AT_LEAST_ONCE
                    )
                    print(f"      → Publish attempted (will be rejected by IoT Core)")
                    attempts += 1
                except Exception as e:
                    print(f"      ✗ SDK Error: {e}")
                
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            print(f"  ✓ Completed {attempts} unauthorized publish attempts")
            print(f"    These should generate auth_failures metrics in IoT Core")
            return attempts
            
        finally:
            print(f"  Disconnecting...")
            disconnect_future = mqtt_connection.disconnect()
            disconnect_future.result()
            print(f"  ✓ Disconnected")

    # =========================================================================
    # Certificate-Based Authentication for Auth Failures Testing
    # =========================================================================
    
    def _get_ca_cert_path(self) -> str:
        """
        Get the Amazon Root CA certificate path.
        
        Downloads the Amazon Root CA1 certificate if not already cached.
        
        Returns:
            Path to the CA certificate file
        """
        import urllib.request
        
        ca_cert_path = os.path.join(tempfile.gettempdir(), 'AmazonRootCA1.pem')
        
        if not os.path.exists(ca_cert_path):
            print(f"    Downloading Amazon Root CA certificate...")
            url = "https://www.amazontrust.com/repository/AmazonRootCA1.pem"
            if not url.startswith("https://"):
                raise ValueError("CA certificate URL must use https")
            urllib.request.urlretrieve(url, ca_cert_path)  # nosec B310 - fixed https Amazon Trust URL, scheme validated above
            print(f"    ✓ Downloaded to {ca_cert_path}")
        
        return ca_cert_path
    
    def create_auth_test_certificate(self, thing_name: str) -> dict:
        """
        Create an IoT certificate with a restrictive policy for auth_failures testing.
        
        Creates:
        1. An IoT thing (if not exists)
        2. A certificate and key pair
        3. A restrictive IoT policy that only allows device/{thingName}/* topics
        4. Attaches the policy and thing to the certificate
        
        Args:
            thing_name: Name of the IoT thing
            
        Returns:
            Dict with certificateArn, certificateId, cert_path, key_path, policy_name
        """
        print(f"\n  Creating auth test certificate for: {thing_name}")
        
        # Create the thing if it doesn't exist
        self.create_thing(thing_name)
        
        # Create certificate
        print(f"    Creating certificate...")
        cert_response = self.iot_client.create_keys_and_certificate(setAsActive=True)
        
        certificate_arn = cert_response['certificateArn']
        certificate_id = cert_response['certificateId']
        certificate_pem = cert_response['certificatePem']
        private_key = cert_response['keyPair']['PrivateKey']
        
        print(f"    ✓ Certificate created: {certificate_id[:8]}...")
        
        # Write certificate and key to temp files
        cert_path = os.path.join(tempfile.gettempdir(), f'{thing_name}.cert.pem')
        key_path = os.path.join(tempfile.gettempdir(), f'{thing_name}.private.key')
        
        with open(cert_path, 'w') as f:
            f.write(certificate_pem)
        with open(key_path, 'w') as f:
            f.write(private_key)
        
        print(f"    ✓ Certificate saved to: {cert_path}")
        print(f"    ✓ Private key saved to: {key_path}")
        
        # Create restrictive policy
        policy_name = f"auth-test-policy-{thing_name}"
        print(f"    Creating restrictive policy: {policy_name}")
        
        try:
            self.iot_client.create_policy(
                policyName=policy_name,
                policyDocument=json.dumps(AUTH_TEST_POLICY_DOCUMENT)
            )
            print(f"    ✓ Policy created")
        except self.iot_client.exceptions.ResourceAlreadyExistsException:
            print(f"    ⚠ Policy already exists, using existing")
        
        # Attach policy to certificate
        print(f"    Attaching policy to certificate...")
        self.iot_client.attach_policy(
            policyName=policy_name,
            target=certificate_arn
        )
        print(f"    ✓ Policy attached")
        
        # Attach thing to certificate
        print(f"    Attaching thing to certificate...")
        self.iot_client.attach_thing_principal(
            thingName=thing_name,
            principal=certificate_arn
        )
        print(f"    ✓ Thing attached")
        
        return {
            'certificateArn': certificate_arn,
            'certificateId': certificate_id,
            'cert_path': cert_path,
            'key_path': key_path,
            'policy_name': policy_name,
            'thing_name': thing_name
        }
    
    def delete_auth_test_certificate(self, cert_info: dict) -> None:
        """
        Clean up certificate, policy, and associated resources.
        
        Args:
            cert_info: Dict returned by create_auth_test_certificate
        """
        certificate_arn = cert_info.get('certificateArn')
        certificate_id = cert_info.get('certificateId')
        policy_name = cert_info.get('policy_name')
        thing_name = cert_info.get('thing_name')
        cert_path = cert_info.get('cert_path')
        key_path = cert_info.get('key_path')
        
        print(f"\n  Cleaning up auth test certificate: {certificate_id[:8] if certificate_id else 'unknown'}...")
        
        try:
            # Detach thing from certificate
            if thing_name and certificate_arn:
                try:
                    self.iot_client.detach_thing_principal(
                        thingName=thing_name,
                        principal=certificate_arn
                    )
                    print(f"    ✓ Detached thing from certificate")
                except Exception as e:
                    print(f"    ⚠ Failed to detach thing: {e}")
            
            # Detach policy from certificate
            if policy_name and certificate_arn:
                try:
                    self.iot_client.detach_policy(
                        policyName=policy_name,
                        target=certificate_arn
                    )
                    print(f"    ✓ Detached policy from certificate")
                except Exception as e:
                    print(f"    ⚠ Failed to detach policy: {e}")
            
            # Deactivate and delete certificate
            if certificate_id:
                try:
                    self.iot_client.update_certificate(
                        certificateId=certificate_id,
                        newStatus='INACTIVE'
                    )
                    self.iot_client.delete_certificate(
                        certificateId=certificate_id,
                        forceDelete=True
                    )
                    print(f"    ✓ Deleted certificate")
                except Exception as e:
                    print(f"    ⚠ Failed to delete certificate: {e}")
            
            # Delete policy
            if policy_name:
                try:
                    self.iot_client.delete_policy(policyName=policy_name)
                    print(f"    ✓ Deleted policy")
                except Exception as e:
                    print(f"    ⚠ Failed to delete policy: {e}")
            
            # Delete thing
            if thing_name:
                self.delete_thing(thing_name)
            
            # Clean up temp files
            for path in [cert_path, key_path]:
                if path and os.path.exists(path):
                    os.remove(path)
                    print(f"    ✓ Removed temp file: {path}")
                    
        except Exception as e:
            print(f"    ✗ Cleanup error: {e}")
    
    def _create_cert_mqtt_connection(
        self,
        device_id: str,
        cert_path: str,
        key_path: str
    ) -> mqtt.Connection:
        """
        Create an MQTT connection using certificate-based authentication.
        
        Args:
            device_id: Client ID for the connection
            cert_path: Path to the device certificate
            key_path: Path to the private key
            
        Returns:
            MQTT connection object
        """
        ca_path = self._get_ca_cert_path()

        # Default MQTT/TLS port is 8883. Some networks (VPNs, corporate or
        # hotel firewalls) reset outbound 8883; AWS IoT supports the same
        # mutual-TLS authentication over port 443 via ALPN, which the SDK
        # enables automatically when port=443. Override with:
        #   export IOT_TEST_MQTT_PORT=443
        port = int(os.environ.get('IOT_TEST_MQTT_PORT', '8883'))

        mqtt_connection = mqtt_connection_builder.mtls_from_path(
            endpoint=self.endpoint,
            cert_filepath=cert_path,
            pri_key_filepath=key_path,
            ca_filepath=ca_path,
            client_id=device_id,
            clean_session=False,
            keep_alive_secs=30,
            port=port
        )

        return mqtt_connection

    def _connect_cert_with_retry(
        self,
        device_id: str,
        cert_path: str,
        key_path: str,
        max_attempts: int = 4
    ) -> mqtt.Connection:
        """
        Create and connect a certificate-based MQTT connection, retrying on
        transient socket/TLS failures (e.g. awscrt AWS_ERROR_SYS_CALL_FAILURE
        when a network middlebox resets the connection).

        A fresh connection object is built for every attempt. Retries use
        exponential backoff (1s, 2s, 4s). Raises the last error if all
        attempts fail.

        Returns:
            A connected MQTT connection.
        """
        last_error = None
        for attempt in range(1, max_attempts + 1):
            mqtt_connection = self._create_cert_mqtt_connection(
                device_id=device_id,
                cert_path=cert_path,
                key_path=key_path
            )
            try:
                mqtt_connection.connect().result()
                return mqtt_connection
            except Exception as e:
                last_error = e
                try:
                    mqtt_connection.disconnect().result()
                except Exception:
                    pass
                if attempt < max_attempts:
                    backoff = 2 ** (attempt - 1)
                    print(f"        Connect attempt {attempt}/{max_attempts} failed ({e}); retrying in {backoff}s")
                    time.sleep(backoff)
        raise last_error
    
    def generate_auth_failures_with_cert(
        self,
        cert_info: dict,
        num_failures: int = 10,
        delay_ms: int = 1000
    ) -> int:
        """
        Generate authorization failures using certificate-based authentication.
        
        This method uses a certificate with a restrictive IoT policy that only
        allows publishing to device/{thingName}/* topics. Publishing to any
        other topic will generate actual authorization failures in IoT Core.
        
        Note: IoT Core disconnects the client after each authorization failure,
        so this method reconnects for each attempt.
        
        Args:
            cert_info: Dict returned by create_auth_test_certificate
            num_failures: Number of unauthorized publish attempts
            delay_ms: Delay between attempts in milliseconds
            
        Returns:
            Number of unauthorized publish attempts made
        """
        thing_name = cert_info['thing_name']
        cert_path = cert_info['cert_path']
        key_path = cert_info['key_path']
        
        # Topics that will be DENIED by the restrictive policy
        # The policy only allows: device/{thingName}/*
        unauthorized_topics = [
            "system/config",
            "admin/commands",
            "root/sensitive",
            f"device/other-device/data",  # Different device
            "$aws/things/other-device/shadow/update",
            "production/critical/data",
            "internal/secrets",
            "management/control",
        ]
        
        print(f"\n  Generating {num_failures} auth failures for: {thing_name}")
        print(f"    Policy allows: device/{thing_name}/*")
        print(f"    Publishing to unauthorized topics to trigger failures...")
        print(f"    Note: IoT Core disconnects after each auth failure, reconnecting each time")
        
        attempts = 0
        for i in range(num_failures):
            topic = unauthorized_topics[i % len(unauthorized_topics)]
            
            # Create a new connection for each attempt since IoT Core
            # disconnects the client after an authorization failure.
            # Connection creation retries on transient socket/TLS errors.
            mqtt_connection = None
            try:
                mqtt_connection = self._connect_cert_with_retry(
                    device_id=thing_name,
                    cert_path=cert_path,
                    key_path=key_path
                )
                
                payload = {
                    "deviceId": thing_name,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "test": "auth_failure_test",
                    "attempt": i + 1
                }
                
                print(f"      {i + 1}/{num_failures}: Publishing to '{topic}'")
                
                try:
                    # The publish call succeeds locally, but IoT Core will reject it
                    # and log an authorization failure because the policy doesn't allow it
                    mqtt_connection.publish(
                        topic=topic,
                        payload=json.dumps(payload),
                        qos=mqtt.QoS.AT_LEAST_ONCE
                    )
                    print(f"        → Attempted (will be rejected by IoT Core)")
                    attempts += 1
                except Exception as e:
                    print(f"        ✗ SDK Error: {e}")
                
            except Exception as e:
                print(f"        ✗ Connection error: {e}")
            finally:
                if mqtt_connection is not None:
                    try:
                        disconnect_future = mqtt_connection.disconnect()
                        disconnect_future.result()
                    except Exception:
                        pass  # Connection may already be closed by IoT Core
            
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
        
        print(f"    ✓ Completed {attempts} unauthorized publish attempts")
        return attempts
    
    def publish_messages_with_cert(
        self,
        cert_info: dict,
        num_messages: int = 10,
        message_size: int = 256,
        delay_ms: int = 100
    ) -> int:
        """
        Publish messages using certificate-based authentication.
        
        Publishes to the allowed topic: device/{thingName}/data
        
        Args:
            cert_info: Dict returned by create_auth_test_certificate
            num_messages: Number of messages to publish
            message_size: Approximate size of each message in bytes
            delay_ms: Delay between messages in milliseconds
            
        Returns:
            Number of messages published
        """
        thing_name = cert_info['thing_name']
        cert_path = cert_info['cert_path']
        key_path = cert_info['key_path']
        
        mqtt_connection = self._connect_cert_with_retry(
            device_id=thing_name,
            cert_path=cert_path,
            key_path=key_path
        )
        
        try:
            print(f"\n  Publishing {num_messages} messages for: {thing_name}")
            print(f"    ✓ Connected with certificate")
            
            # Use allowed topic
            topic = f"device/{thing_name}/data"
            published = 0
            
            print(f"    Publishing to: {topic}")
            
            for i in range(num_messages):
                payload = {
                    "deviceId": thing_name,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sequence": i,
                    "temperature": 20.0 + random.uniform(-5, 5),
                    "humidity": 50.0 + random.uniform(-10, 10),
                    "padding": "x" * max(0, message_size - 150)
                }
                
                mqtt_connection.publish(
                    topic=topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                published += 1
                
                if (i + 1) % 10 == 0:
                    print(f"      Progress: {i + 1}/{num_messages}")
                
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            print(f"    ✓ Published {published} messages")
            return published
            
        finally:
            print(f"    Disconnecting...")
            disconnect_future = mqtt_connection.disconnect()
            disconnect_future.result()
            print(f"    ✓ Disconnected")
