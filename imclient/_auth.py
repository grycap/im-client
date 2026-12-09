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

from typing import Dict, List, Union


def build_auth_data(auth_data: Union[str, List[Dict[str, str]], None]) -> str:
    """
    Build the value of the Authorization header used to authenticate with the IM REST API.

    Arguments:
       - auth_data(string or :py:class:`list` of :py:class:`dict` of str objects): Authentication
         data to access the cloud providers and the IM (as returned by ``read_auth_data``).
    Returns(string): The string to use as the value of the Authorization header.
    """
    rest_auth_data = ""
    if auth_data:
        if isinstance(auth_data, str):
            rest_auth_data = auth_data
        else:
            for item in auth_data:
                for key, value in item.items():
                    value = value.replace("\n", "\\\\n")
                    rest_auth_data += "%s = %s;" % (key, value)
                rest_auth_data += "\\n"
    return rest_auth_data
