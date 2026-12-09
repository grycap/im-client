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

import asyncio
import inspect
import os
from optparse import Values
from typing import Any, AsyncGenerator, Callable, Dict, List, Literal, Optional, Tuple, Type, Union

import httpx


DescTypes = Literal["radl", "json", "yaml", "yml"]
AsyncVMGenerator = AsyncGenerator[Tuple[str, Optional[str]], None]

#: Default per-request timeout (in seconds) applied by the async client.
DEFAULT_TIMEOUT: float = 60.0

#: States that mean the infrastructure is still being deployed.
PENDING_STATES = ("pending", "running", "unknown")


class AsyncIMClient:
    """
    Asynchronous class to connect with the Infrastructure Manager.

    It mirrors the synchronous :py:class:`imclient.IMClient` API but performs the REST calls using
    :py:class:`httpx.AsyncClient`, reusing a single connection across calls. Unlike the synchronous
    client it applies a configurable per-request timeout.

    Error handling follows the same convention as the synchronous client: failures raise
    exceptions (:py:class:`httpx.HTTPStatusError` for HTTP errors, :py:class:`httpx.TransportError`
    for network errors) instead of returning ``(success, result)`` tuples, so callers can
    inspect the full response on failure.
    """

    def __init__(self, options: Values, auth_data: Union[str, List[Dict[str, str]], None],
                 args: List[str], timeout: Union[float, httpx.Timeout, None] = None,
                 transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
        self.args: List[str] = args
        self.options: Values = options
        self.auth_data: Union[str, List[Dict[str, str]], None] = auth_data
        # Imported lazily to avoid a module cycle: the sync adapter imports this module.
        from imclient.imclient import IMClient
        self.rest_auth_data: str = IMClient.build_auth_data(auth_data)
        self.timeout: Union[float, httpx.Timeout] = timeout if timeout is not None else DEFAULT_TIMEOUT
        self._http_client: httpx.AsyncClient = httpx.AsyncClient(verify=self.options.verify,
                                                            timeout=self.timeout,
                                                            transport=transport)

    @staticmethod
    def init_client(im_url: str, auth_data: Union[str, List[Dict[str, str]]], ssl_verify: bool = False,
                    timeout: Optional[float] = None,
                    transport: Optional[httpx.AsyncBaseTransport] = None) -> "AsyncIMClient":
        """
        Create and initialize the AsyncIMClient class.

        Arguments:
           - im_url(string): URL to the IM API.
           - auth_data(:py:class:`dict` of str objects): Authentication data to access cloud provider
                                                         (as returned by `read_auth_data` function).
           - ssl_verify(boolean): Flag to specify if ssl certificates must be validated. Default `False`.
           - timeout(float): Per-request timeout in seconds. Default
                             :py:data:`imclient.asyncclient.DEFAULT_TIMEOUT`.
           - transport(:py:class:`httpx.AsyncBaseTransport`): Optional custom async transport (useful
                                                              for testing). Default `None`.
        Returns(:py:class:`imclient.asyncclient.AsyncIMClient`): A client ready to interact with an IM instance.
        """
        options = {"force": False, "quiet": True, "name": None, "system_name": None}
        options["restapi"] = im_url
        options["verify"] = ssl_verify
        return AsyncIMClient(Values(options), auth_data, [], timeout, transport)

    async def __aenter__(self) -> "AsyncIMClient":
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """
        Close the underlying HTTP connection pool and release its connections.

        The client must not be used for further requests after this operation. Prefer using the client as an async
        context manager to close it automatically.
        Returns: `None`.
        """
        await self._http_client.aclose()

    async def _request(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
                       params: Optional[Dict[str, str]] = None, content: Optional[str] = None) -> httpx.Response:
        """Perform a REST request and raise for non-successful responses."""
        resp = await self._http_client.request(method, url, headers=headers, params=params, content=content)
        resp.raise_for_status()
        return resp

    async def create(self, inf_desc: str, desc_type: DescTypes = "radl", asyncr: bool = False,
                     dry_run: bool = False) -> Any:
        """
        Create an infrastructure.

        Arguments:
           - inf_desc(string): Infrastructure description in RADL (plain or JSON) or TOSCA.
           - desc_type(string): Infrastructure description type ("radl", "json", "yaml" or "yml").
           - asyncr(boolean): Flag to specify if the creation call will be asynchronous.
                              Default `False`.
           - dry_run(boolean): Flag to specify if the creation call will be a dry run (i.e.,
                               no actual creation). Default `False`.
        Returns: The ID of the created infrastructure.
        Raises: :py:class:`httpx.HTTPStatusError` if the creation fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        if desc_type == "json":
            headers["Content-Type"] = "application/json"
        elif desc_type in ("yaml", "yml"):
            headers["Content-Type"] = "text/yaml"
        url = "%s/infrastructures" % self.options.restapi
        params = {}
        if asyncr:
            params["async"] = "yes"
        if dry_run:
            params["dry_run"] = "yes"
        resp = await self._request("POST", url, headers=headers, params=params, content=str(inf_desc))
        if dry_run:
            return resp.json()
        else:
            return os.path.basename(resp.text)

    async def get_infra_property(self, inf_id: str, prop: str) -> Any:
        """
        Get an infrastructure property.

        Arguments:
           - inf_id(string): Infrastructure ID.
           - prop(string): Property to get. Valid values: "radl", "contmsg", "state", "outputs".
        Returns: The value of the property.
        Raises: :py:class:`httpx.HTTPStatusError` if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data, "Accept": "application/json"}
        url = "%s/infrastructures/%s/%s" % (self.options.restapi, inf_id, prop)
        resp = await self._request("GET", url, headers=headers)
        return resp.json()[prop]

    async def destroy(self, inf_id: str, asyncr: bool = False) -> None:
        """
        Destroy an infrastructure.

        Arguments:
           - inf_id(string): Infrastructure ID.
           - asyncr(boolean): Flag to specify if the deletion call will be asynchronous.
                              Default `False`.
        Raises: :py:class:`httpx.HTTPStatusError` if the deletion fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s" % (self.options.restapi, inf_id)
        params = {}
        if self.options.force:
            params["force"] = "yes"
        if asyncr:
            params["async"] = "yes"
        await self._request("DELETE", url, headers=headers, params=params)

    async def wait(self, inf_id: str, max_time: int = 36000, poll_interval: int = 30) -> str:
        """
        Wait until an infrastructure is configured or fails.

        Arguments:
           - inf_id(string): Infrastructure ID.
           - max_time(int): Maximum time to wait in seconds. Default 36000 (10h).
           - poll_interval(int): Time in seconds between state queries. Default 30.
        Returns(string): Final state message on success.
        Raises: :py:class:`TimeoutError` on timeout, :py:class:`RuntimeError` if the
                infrastructure reaches a final non-configured state.
        """
        return await self._wait(inf_id, max_time, poll_interval)

    async def _wait(self, inf_id: str, max_time: int = 36000, poll_interval: int = 30,
                    on_poll: Optional[Callable[[str], Any]] = None,
                    error_type: Type[Exception] = RuntimeError) -> str:
        """
        Poll an infrastructure state, with customization for the sync CLI adapter.

        Arguments:
           - inf_id(string): Infrastructure ID.
           - max_time(int): Maximum time to wait in seconds.
           - poll_interval(int): Time in seconds between state queries.
           - on_poll(callable): Optional callback invoked with each final or pending state.
           - error_type(type): Exception type raised for a final non-configured state.
        Returns(string): Final state message on success.
        Raises: :py:class:`TimeoutError` on timeout or ``error_type`` on an unsuccessful final state.
        """
        unknown_count = 0
        waited = 0
        state = "pending"
        while state in PENDING_STATES and unknown_count < 3 and waited < max_time:
            try:
                res = await self.get_infra_property(inf_id, "state")
                state = res["state"]
            except Exception:
                state = "unknown"

            if state == "unknown":
                unknown_count += 1

            if on_poll is not None:
                poll_result = on_poll(state)
                if inspect.isawaitable(poll_result):
                    await poll_result

            if state in PENDING_STATES:
                await asyncio.sleep(poll_interval)
                waited += poll_interval

        if state == "configured":
            return "The infrastructure is in state: %s" % state
        elif waited >= max_time:
            raise TimeoutError("Timeout waiting.")
        else:
            raise error_type("The infrastructure is in state: %s" % state)

    async def create_wait_outputs(self, inf_desc: str, desc_type: DescTypes = "radl",
                                  max_time: int = 36000, poll_interval: int = 30) -> Dict[str, Any]:
        """
        Create an infrastructure, wait until it is configured and return its outputs.

        Arguments:
           - inf_desc(string): Infrastructure description in RADL (plain or JSON) or TOSCA.
           - desc_type(string): Infrastructure description type ("radl", "json", "yaml" or "yml").
           - max_time(int): Maximum time to wait in seconds. Default 36000 (10h).
           - poll_interval(int): Time in seconds between state queries. Default 30.
        Returns(dict): The infrastructure outputs (including the ``infid`` key).
        Raises: :py:class:`httpx.HTTPStatusError` if any HTTP step fails,
                :py:class:`TimeoutError` on wait timeout, :py:class:`RuntimeError` on wait failure.
        """
        inf_id = await self.create(inf_desc, desc_type)
        await self.wait(inf_id, max_time, poll_interval)
        outputs = await self.get_infra_property(inf_id, "outputs")
        outputs["infid"] = inf_id
        return outputs

    async def removeresource(self, inf_id: str, vm_list: List[int],
                             context: Optional[bool] = None) -> List[int]:
        """
        Remove resources from an infrastructure
        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_list(list of strings): List of VM IDs to delete.
           - context(boolean): Flag to disable the contextualization at the end.
        Returns: The list of deleted VM IDs.
        Raises: HTTPError if the deletion fails.
        """
        vm_list_str = ",".join(str(vm_id) for vm_id in vm_list)
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s/vms/%s" % (self.options.restapi.rstrip("/"), inf_id, vm_list_str)
        params = {"context": "0"} if context is False else None
        await self._request("DELETE", url, headers=headers, params=params)
        return vm_list

    async def addresource(self, inf_id: str, inf_desc: str, desc_type: DescTypes,
                          context: Optional[bool] = None) -> List[str]:
        """
        Add resources into an infrastructure
        Arguments:
           - inf_id(string): Infrastructure ID.
           - inf_desc(string): Infrastructure description in RADL (plain or JSON) or TOSCA.
           - desc_type(string): Infrastructure description type ("radl", "json", "yaml" or "yml")
           - context(boolean): Flag to disable the contextualization at the end.
        Returns: The list of added VM IDs.
        Raises: HTTPError if the addition fails.
        """
        headers = {"Authorization": self.rest_auth_data, "Accept": "application/json"}
        if desc_type in ("yaml", "yml"):
            headers["Content-Type"] = "text/yaml"
        elif desc_type == "json":
            headers["Content-Type"] = "application/json"
        url = "%s/infrastructures/%s" % (self.options.restapi, inf_id)
        params = {"context": "0"} if context is False else None
        resp = await self._request("POST", url, headers=headers, params=params, content=str(inf_desc))
        return [os.path.basename(list(elem.values())[0]) for elem in resp.json()["uri-list"]]

    async def alter(self, inf_id: str, vm_id: str, inf_desc: str) -> str:
        """
        Modifies the features of a VM
        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_id(string): VM ID.
           - inf_desc(string): Infrastructure description in RADL (plain).
        Returns: The RADL of the modified VM.
        Raises: HTTPError if the alteration fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s/vms/%s" % (self.options.restapi, inf_id, vm_id)
        resp = await self._request("PUT", url, headers=headers, content=str(inf_desc))
        return resp.text

    async def reconfigure(self, inf_id: str, inf_desc: str, desc_type: DescTypes = "radl",
                          vm_list: Optional[List[int]] = None) -> None:
        """
        Reconfigure the infrastructure
        Arguments:
           - inf_id(string): Infrastructure ID.
           - inf_desc(string): Infrastructure description in RADL (plain), JSON or YAML.
           - vm_list(list of strings): Optional list of VM IDs to reconfigure (default all).
        Raises: HTTPError if the reconfiguration fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        if desc_type == "json":
            headers["Content-Type"] = "application/json"
        elif desc_type in ("yaml", "yml"):
            headers["Content-Type"] = "text/yaml"
        url = "%s/infrastructures/%s/reconfigure" % (self.options.restapi, inf_id)
        params = {}
        if vm_list:
            params["vm_list"] = ",".join(str(vm_id) for vm_id in vm_list)
        await self._request("PUT", url, headers=headers, params=params, content=str(inf_desc))

    async def getvminfo(self, inf_id: str, vm_id: str, prop: Optional[str] = None,
                        system_name: Optional[str] = None) -> str:
        """
        Get VM info.

        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_id(string): VM ID.
           - prop(string): Optional RADL property to get.
           - system_name(string): Optional system name to filter the VMs.
        Returns: The value of the property.
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s/vms/%s" % (self.options.restapi, inf_id, vm_id)
        if prop and not system_name:
            url += "/" + prop
        resp = await self._request("GET", url, headers=headers)
        if not system_name:
            return resp.text

        from radl import radl_parse
        radl_info = radl_parse.parse_radl(resp.text)
        if radl_info.systems[0].name != system_name:
            return ""
        if prop:
            return radl_info.systems[0].getValue(prop)
        return resp.text

    async def _get_vms_info_generator(self, inf_id: str, vm_ids: List[str], prop: Optional[str],
                                      system_name: Optional[str]) -> AsyncVMGenerator:
        """Helper function to return a generator."""
        for vm_id in vm_ids:
            try:
                radl = await self.getvminfo(inf_id, vm_id, prop, system_name)
            except Exception:
                radl = None
            yield vm_id, radl

    async def getinfo(self, inf_id: str, prop: Optional[str] = None,
                      system_name: Optional[str] = None) -> AsyncVMGenerator:
        """
        Get infrastructure info.

        Arguments:
           - inf_id(string): Infrastructure ID.
           - prop(string): Optional RADL property to get.
           - system_name(string): Optional system name to filter the VMs.
        Returns: An async generator yielding the property for each VM in the infrastructure.
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data, "Accept": "application/json"}
        url = "%s/infrastructures/%s" % (self.options.restapi, inf_id)
        resp = await self._request("GET", url, headers=headers)
        vm_ids = [os.path.basename(list(elem.values())[0]) for elem in resp.json()["uri-list"]]
        return self._get_vms_info_generator(inf_id, vm_ids, prop, system_name)

    async def list_infras(self, flt: Optional[str] = None) -> List[str]:
        """
        Get the list of user infrastructures

        Arguments:
           - flt(string): Optional filter (as regular expression) to filter the infrastructures.
        Returns: The list of infrastructure IDs matching the filter.
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data, "Accept": "application/json"}
        url = "%s/infrastructures" % self.options.restapi
        if flt:
            url += "?filter=%s" % flt
        resp = await self._request("GET", url, headers=headers)
        return [os.path.basename(list(elem.values())[0]) for elem in resp.json()["uri-list"]]

    async def infra_op(self, inf_id: str, operation: str) -> None:
        """
        Call an infrastructure operation (start or stop)

        Arguments:
           - inf_id(string): Infrastructure ID.
           - operation(string): Operation to call: "start" or "stop".
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s/%s" % (self.options.restapi, inf_id, operation)
        await self._request("PUT", url, headers=headers)

    async def start_infra(self, inf_id: str) -> None:
        """
        Start an infrastructure (previously stopped)

        Arguments:
           - inf_id(string): Infrastructure ID.
        Raises: HTTPError if the operation fails.
        """
        await self.infra_op(inf_id, "start")

    async def stop_infra(self, inf_id: str) -> None:
        """
        Stop an infrastructure

        Arguments:
           - inf_id(string): Infrastructure ID.
        Raises: HTTPError if the operation fails.
        """
        await self.infra_op(inf_id, "stop")

    async def vm_op(self, inf_id: str, vm_id: str, operation: str) -> None:
        """
        Call a VM operation (start, stop or reboot)

        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_id(string): VM ID.
           - operation(string): Operation to call: "start", "stop" or "reboot".
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s/vms/%s/%s" % (self.options.restapi, inf_id, vm_id, operation)
        await self._request("PUT", url, headers=headers)

    async def start_vm(self, inf_id: str, vm_id: str) -> None:
        """
        Start an VM (previously stopped)

        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_id(string): VM ID.
        Raises: HTTPError if the operation fails.
        """
        await self.vm_op(inf_id, vm_id, "start")

    async def stop_vm(self, inf_id: str, vm_id: str) -> None:
        """
        Stop an VM

        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_id(string): VM ID.
        Raises: HTTPError if the operation fails.
        """
        await self.vm_op(inf_id, vm_id, "stop")

    async def reboot_vm(self, inf_id: str, vm_id: str) -> None:
        """
        Reboot an VM

        Arguments:
           - inf_id(string): Infrastructure ID.
           - vm_id(string): VM ID.
        Raises: HTTPError if the operation fails.
        """
        await self.vm_op(inf_id, vm_id, "reboot")

    async def getversion(self) -> str:
        """
        Get IM server version

        Returns: The version string.
        Raises: HTTPError if the operation fails.
        """
        url = "%s/version" % self.options.restapi
        resp = await self._request("GET", url)
        return resp.text

    async def export_data(self, inf_id: str, delete: Optional[bool] = None) -> dict:
        """
        Export infrastructure data

        Arguments:
           - inf_id(string): Infrastructure ID.
           - delete(boolean): Flag to specify if the infrastructure will be deleted after exporting the data.
                              Default `False`.
        Returns: The json data of the infrastructure.
        Raises: HTTPError if the operation fails.
        """
        if len(self.args) >= 2:
            delete = bool(int(self.args[1]))
        headers = {"Authorization": self.rest_auth_data, "Accept": "application/json"}
        url = "%s/infrastructures/%s/data" % (self.options.restapi, inf_id)
        params = {"delete": "yes"} if delete else None
        resp = await self._request("GET", url, headers=headers, params=params)
        return resp.json()["data"]

    async def import_data(self, data: str) -> str:
        """
        Import infrastructure data

        Arguments:
           - data(string): Json data with the Infrastructure info.
        Returns: The ID of the imported infrastructure.
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures" % self.options.restapi
        resp = await self._request("PUT", url, headers=headers, content=data)
        return os.path.basename(resp.text)

    async def get_cloud_info(self, cloud_id: str, operation: str) -> Union[list, dict]:
        """
        Get Cloud provider info

        Arguments:
           - cloud_id(string): ID of the cloud provider (as defined in the auth data).
           - operation(string): Type of information to get: "images" or "quotas".
        Returns: The response of the REST API call with the requested information.
        Raises: HTTPError if the operation fails.
        """
        headers = {"Authorization": self.rest_auth_data, "Accept": "application/json"}
        url = "%s/clouds/%s/%s" % (self.options.restapi, cloud_id, operation)
        resp = await self._request("GET", url, headers=headers)
        return resp.json()[operation]

    async def get_cloud_images(self, cloud_id: str) -> list:
        """
        Get Cloud provider images

        Arguments:
           - cloud_id(string): ID of the cloud provider (as defined in the auth data).
        Returns: The list of images available in the cloud provider.
        Raises: HTTPError if the operation fails.
        """
        return await self.get_cloud_info(cloud_id, "images")

    async def get_cloud_quotas(self, cloud_id: str) -> dict:
        """
        Get Cloud provider quotas

        Arguments:
           - cloud_id(string): ID of the cloud provider (as defined in the auth data).
        Returns: The quotas available in the cloud provider.
        Raises: HTTPError if the operation fails.
        """
        return await self.get_cloud_info(cloud_id, "quotas")

    async def change_auth(self, inf_id: str, new_auth_data: List[Dict[str, str]],
                          overwrite: Optional[bool] = None) -> None:
        """
        Change ownership of an infrastructure

        Arguments:
           - inf_id(string): Infrastructure ID.
           - new_auth_data(string): New Infrastructure Manager auth data to set.
           - overwrite(boolean): Flag to specify if the auth data will be overwrited.
                                 Default `False`.
        Raises: HTTPError if the operation fails.
        """
        import json
        headers = {"Authorization": self.rest_auth_data}
        url = "%s/infrastructures/%s/authorization" % (self.options.restapi, inf_id)
        params = {"overwrite": "1"} if overwrite else None
        await self._request("POST", url, headers=headers, params=params, content=json.dumps(new_auth_data[0]))
