#! /usr/bin/env python
#
# IM - Infrastructure Manager
# Copyright (C) 2011 - GRyCAP - Universitat Politecnica de Valencia
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import sys
import unittest

import httpx
import requests

sys.path.append("..")
sys.path.append(".")

from imclient import IMClient, AsyncIMClient


AUTH = [
    {"type": "InfrastructureManager", "username": "someuser", "password": "somepass"},
    {"id": "one", "type": "OpenNebula", "host": "server:2633", "username": "user", "password": "pass"},
]

IM_URL = "https://im.example.com/im"

OUTPUT_PATHS = ("/im/infrastructures/infid/outputs", "/im/infrastructures/inf1/outputs")


class TestAsyncClient(unittest.IsolatedAsyncioTestCase):
    """
    Class to test the IM async client
    """

    @staticmethod
    def get_transport(recorded=None):
        """
        Build a httpx.MockTransport that emulates the subset of the IM REST API used by the client.
        """
        if recorded is None:
            recorded = []

        def handler(request):
            recorded.append(request)
            path = request.url.path
            if request.method == "POST" and path == "/im/infrastructures":
                return httpx.Response(200, text="http://localhost/im/infrastructures/inf1")
            elif request.method == "GET" and path == "/im/infrastructures/infid/state":
                return httpx.Response(200, json={"state": {"state": "running", "vm_states": {"vm1": "running"}}})
            elif request.method == "GET" and path == "/im/infrastructures/inf1/state":
                return httpx.Response(200, json={"state": {"state": "configured", "vm_states": {"vm1": "configured"}}})
            elif request.method == "GET" and path in OUTPUT_PATHS:
                return httpx.Response(200, json={"outputs": {"output1": "value1", "output2": "value2"}})
            elif request.method == "DELETE" and path == "/im/infrastructures/infid":
                return httpx.Response(200, text="")
            return httpx.Response(404, text="not found")

        return httpx.MockTransport(handler), recorded

    async def test_auth_header_parity(self):
        """
        The async client must build exactly the same Authorization header as the sync client.
        """
        with IMClient.init_client(IM_URL, AUTH) as sync:
            async_client = AsyncIMClient.init_client(IM_URL, AUTH, transport=httpx.MockTransport(lambda r: None))
            self.assertEqual(sync.rest_auth_data, async_client.rest_auth_data)
        await async_client.aclose()

    async def test_auth_header_multiline_parity(self):
        """
        Newlines inside auth values must be escaped exactly as in the sync client.
        """
        auth = [{"type": "InfrastructureManager", "username": "user", "password": "line1\nline2"}]
        with IMClient.init_client(IM_URL, auth) as sync:
            async_client = AsyncIMClient.init_client(IM_URL, auth, transport=httpx.MockTransport(lambda r: None))
            self.assertEqual(sync.rest_auth_data, async_client.rest_auth_data)
        self.assertIn("password = line1\\\\nline2;", async_client.rest_auth_data)
        await async_client.aclose()

    async def test_auth_header_string_parity(self):
        """
        A string auth value must be passed through verbatim.
        """
        with IMClient.init_client(IM_URL, "Bearer sometoken") as sync:
            async_client = AsyncIMClient.init_client(IM_URL, "Bearer sometoken",
                                                     transport=httpx.MockTransport(lambda r: None))
            self.assertEqual(sync.rest_auth_data, async_client.rest_auth_data)
        self.assertEqual(async_client.rest_auth_data, "Bearer sometoken")
        await async_client.aclose()

    async def test_create(self):
        """
        Test create operation: body verbatim, content type and inf_id parsing.
        """
        transport, recorded = self.get_transport()
        desc = "description desc (name = 'test')\nsystem node ()"
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            inf_id = await client.create(desc, "yaml")

        self.assertEqual(inf_id, "inf1")
        self.assertEqual(recorded[0].content.decode(), desc)
        self.assertEqual(recorded[0].headers["Content-Type"], "text/yaml")
        self.assertEqual(recorded[0].headers["Authorization"], IMClient.build_auth_data(AUTH))

    async def test_create_json(self):
        """
        Test create operation with a JSON description.
        """
        transport, recorded = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            inf_id = await client.create('{"description": "test"}', "json")

        self.assertEqual(inf_id, "inf1")
        self.assertEqual(recorded[0].headers["Content-Type"], "application/json")

    async def test_create_async_param(self):
        """
        Test that the asyncr flag is passed as the REST "async" query parameter.
        """
        transport, recorded = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            await client.create("system node ()", "yaml", asyncr=True)

        self.assertEqual(recorded[0].url.params["async"], "yes")

    async def test_get_state(self):
        """
        Test get_infra_property for the state property.
        """
        transport, recorded = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            value = await client.get_infra_property("infid", "state")

        self.assertEqual(value, {"state": "running", "vm_states": {"vm1": "running"}})
        self.assertEqual(recorded[0].headers["Accept"], "application/json")

    async def test_get_outputs(self):
        """
        Test get_infra_property for the outputs property.
        """
        transport, _ = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            value = await client.get_infra_property("infid", "outputs")

        self.assertEqual(value, {"output1": "value1", "output2": "value2"})

    async def test_destroy(self):
        """
        Test destroy operation.
        """
        transport, recorded = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            await client.destroy("infid")

        self.assertEqual(recorded[0].method, "DELETE")
        self.assertEqual(recorded[0].url.path, "/im/infrastructures/infid")

    async def test_http_error_raises(self):
        """
        Test that a non-2xx response raises HTTPStatusError (same convention as the sync client).
        """
        transport, _ = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            with self.assertRaises(httpx.HTTPStatusError) as cm:
                await client.get_infra_property("unknown", "outputs")

        self.assertIn("404", str(cm.exception))

    async def test_timeout_applied(self):
        """
        Test that the configured timeout is applied and that a timeout raises TransportError.
        """
        def handler(request):
            raise httpx.ConnectTimeout("timed out")

        async with AsyncIMClient.init_client(IM_URL, AUTH, timeout=5.0,
                                             transport=httpx.MockTransport(handler)) as client:
            self.assertEqual(client._http_client.timeout.connect, 5.0)
            with self.assertRaises(httpx.TimeoutException):
                await client.create("system node ()")

    async def test_wait(self):
        """
        Test the wait operation until the infrastructure is configured.
        """
        transport, _ = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            result = await client.wait("inf1", poll_interval=0)

        self.assertEqual(result, "The infrastructure is in state: configured")

    async def test_wait_failure(self):
        """
        Test that wait raises RuntimeError on a final non-configured state.
        """
        def handler(request):
            return httpx.Response(200, json={"state": {"state": "failed", "vm_states": {}}})

        async with AsyncIMClient.init_client(IM_URL, AUTH,
                                             transport=httpx.MockTransport(handler)) as client:
            with self.assertRaises(RuntimeError):
                await client.wait("infid", poll_interval=0)

    async def test_wait_timeout(self):
        """
        Test that wait raises TimeoutError when max_time is exceeded.
        """
        async with AsyncIMClient.init_client(IM_URL, AUTH,
                                             transport=httpx.MockTransport(lambda r: None)) as client:
            with self.assertRaises(TimeoutError):
                await client.wait("infid", max_time=0, poll_interval=0)

    async def test_create_wait_outputs(self):
        """
        Test the create_wait_outputs operation.
        """
        transport, _ = self.get_transport()
        async with AsyncIMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            outputs = await client.create_wait_outputs("system node ()", "yaml", poll_interval=0)

        self.assertEqual(outputs, {"infid": "inf1", "output1": "value1", "output2": "value2"})

    def test_sync_adapter_delegates_and_translates_errors(self):
        """The sync facade reuses AsyncIMClient and retains requests exceptions."""
        transport, recorded = self.get_transport()
        client = IMClient.init_client(IM_URL, AUTH, transport=transport)
        try:
            self.assertEqual(client.create("system node ()"), "inf1")
            self.assertEqual(recorded[0].method, "POST")
            with self.assertRaises(requests.HTTPError) as cm:
                client.get_infra_property("unknown", "outputs")
            self.assertEqual(cm.exception.response.status_code, 404)
            self.assertEqual(cm.exception.response.request.method, "GET")
            self.assertEqual(cm.exception.request.url,
                             IM_URL + "/infrastructures/unknown/outputs")
        finally:
            client.close()

        self.assertTrue(client._async_client._http_client.is_closed)

    async def test_sync_adapter_inside_running_loop(self):
        """The sync facade can run while the calling thread owns another event loop."""
        transport, _ = self.get_transport()
        with IMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            self.assertEqual(client.create("system node ()"), "inf1")

    def test_sync_adapter_exception_type_parity(self):
        """Specific HTTPX transport errors map to their established requests types."""
        request = httpx.Request("GET", IM_URL)
        exception_types = (
            (httpx.ConnectTimeout("error", request=request), requests.ConnectTimeout),
            (httpx.ReadTimeout("error", request=request), requests.ReadTimeout),
            (httpx.WriteTimeout("error", request=request), requests.Timeout),
            (httpx.PoolTimeout("error", request=request), requests.Timeout),
            (httpx.ProxyError("error", request=request), requests.exceptions.ProxyError),
            (httpx.UnsupportedProtocol("error", request=request), requests.exceptions.InvalidSchema),
            (httpx.TooManyRedirects("error", request=request), requests.TooManyRedirects),
            (httpx.ConnectError("error", request=request), requests.ConnectionError),
            (httpx.ReadError("error", request=request), requests.ConnectionError),
            (httpx.WriteError("error", request=request), requests.ConnectionError),
            (httpx.RemoteProtocolError("error", request=request), requests.ConnectionError),
            (httpx.TimeoutException("error", request=request), requests.Timeout),
            (httpx.RequestError("error", request=request), requests.RequestException),
        )

        async def raise_error(error):
            raise error

        with IMClient.init_client(IM_URL, AUTH) as client:
            for error, expected_type in exception_types:
                with self.subTest(httpx_error=type(error).__name__):
                    with self.assertRaises(expected_type):
                        client._run(raise_error(error))

    async def test_list_filter_is_not_double_encoded(self):
        """Pre-escaped filters reach the server without encoding percent signs twice."""
        recorded = []

        def handler(request):
            recorded.append(request)
            return httpx.Response(200, json={"uri-list": []})

        async with AsyncIMClient.init_client(IM_URL, AUTH,
                                             transport=httpx.MockTransport(handler)) as client:
            await client.list_infras("%5Einfra%24")

        self.assertEqual(recorded[0].url.query, b"filter=%5Einfra%24")

    def test_sync_wait_retains_legacy_exception(self):
        """The private CLI wait path still raises the legacy generic Exception."""
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, json={"state": {"state": "failed", "vm_states": {}}}))
        with IMClient.init_client(IM_URL, AUTH, transport=transport) as client:
            client.args = ["infid"]
            with self.assertRaises(Exception) as cm:
                client._wait()

        self.assertIs(type(cm.exception), Exception)

    async def test_aclose(self):
        """
        Test that aclose closes the connection pool.
        """
        client = AsyncIMClient.init_client(IM_URL, AUTH, transport=httpx.MockTransport(lambda r: None))
        await client.aclose()
        self.assertTrue(client._http_client.is_closed)


if __name__ == '__main__':
    unittest.main()
