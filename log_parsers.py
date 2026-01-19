"""
Multi-Format Log Parser Module
Supports: EVTX, CSV, JSON, XML, TXT log formats
Auto-detects format and normalizes events to common structure
"""

import os
import json
import csv
import re
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime
from collections import OrderedDict

try:
    from Evtx.Evtx import Evtx
    EVTX_AVAILABLE = True
except ImportError:
    EVTX_AVAILABLE = False

try:
    import xmltodict
    XMLTODICT_AVAILABLE = True
except ImportError:
    XMLTODICT_AVAILABLE = False

try:
    import pandas as pd
    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False


class NormalizedEvent:
    """Normalized event structure for all log formats"""
    def __init__(self, **kwargs):
        self.event_id = kwargs.get('event_id')
        self.timestamp = kwargs.get('timestamp')
        self.level = kwargs.get('level', 'Information')
        self.source = kwargs.get('source', 'Unknown')
        self.computer = kwargs.get('computer', 'Unknown')
        self.process_name = kwargs.get('process_name')
        self.process_id = kwargs.get('process_id')
        self.user = kwargs.get('user')
        self.command_line = kwargs.get('command_line')
        self.parent_process = kwargs.get('parent_process')
        self.ip_address = kwargs.get('ip_address')
        self.port = kwargs.get('port')
        self.file_path = kwargs.get('file_path')
        self.registry_key = kwargs.get('registry_key')
        self.raw_data = kwargs.get('raw_data', {})
        self.message = kwargs.get('message', '')

    def to_dict(self):
        """Convert to dictionary"""
        return {k: v for k, v in self.__dict__.items() if v is not None}

    def __repr__(self):
        return f"<NormalizedEvent ID={self.event_id} Time={self.timestamp}>"


class BaseLogParser(ABC):
    """Abstract base class for log parsers"""
    
    @abstractmethod
    def can_parse(self, file_path: str) -> bool:
        """Check if this parser can handle the file"""
        pass
    
    @abstractmethod
    def parse(self, file_path: str, max_events: int = 50000) -> List[NormalizedEvent]:
        """Parse log file and return normalized events"""
        pass


class EVTXParser(BaseLogParser):
    """Parser for Windows EVTX files"""
    
    def can_parse(self, file_path: str) -> bool:
        """Check if file is EVTX format"""
        if not EVTX_AVAILABLE:
            return False
        return file_path.lower().endswith('.evtx')
    
    def parse(self, file_path: str, max_events: int = 50000) -> List[NormalizedEvent]:
        """Parse EVTX file"""
        events = []
        
        if not EVTX_AVAILABLE:
            raise ImportError("python-evtx is required for EVTX parsing")
        
        try:
            with Evtx(file_path) as log:
                for i, record in enumerate(log.records()):
                    if i >= max_events:
                        break
                    
                    try:
                        # Get XML
                        xml = None
                        try:
                            xml = record.xml()
                        except:
                            try:
                                xml = record.record_xml()
                            except:
                                continue
                        
                        if not xml:
                            continue
                        
                        # Parse XML
                        root = ET.fromstring(xml)
                        
                        # Extract common fields
                        event_id = None
                        timestamp = None
                        level = None
                        source = None
                        computer = None
                        message = ""
                        
                        # System section
                        for elem in root.iter():
                            tag = elem.tag
                            
                            if tag.endswith('EventID'):
                                try:
                                    event_id = int(elem.text) if elem.text else None
                                except:
                                    event_id = elem.text
                            
                            elif tag.endswith('TimeCreated'):
                                timestamp = elem.attrib.get('SystemTime')
                            
                            elif tag.endswith('Level'):
                                level = elem.text
                            
                            elif tag.endswith('Provider'):
                                source = elem.attrib.get('Name', 'Unknown')
                            
                            elif tag.endswith('Computer'):
                                computer = elem.text
                        
                        # EventData section - extract process info, network info, etc.
                        event_data = {}
                        for elem in root.iter():
                            if elem.tag.endswith('Data'):
                                name = elem.attrib.get('Name', '')
                                value = elem.text
                                if name and value:
                                    event_data[name] = value
                        
                        # Create normalized event
                        event = NormalizedEvent(
                            event_id=event_id,
                            timestamp=timestamp,
                            level=self._map_level(level),
                            source=source,
                            computer=computer,
                            process_name=event_data.get('ProcessName') or event_data.get('Image'),
                            process_id=event_data.get('ProcessId'),
                            user=event_data.get('User') or event_data.get('SubjectUserName'),
                            command_line=event_data.get('CommandLine'),
                            parent_process=event_data.get('ParentImage') or event_data.get('ParentProcessName'),
                            ip_address=event_data.get('IpAddress') or event_data.get('SourceAddress'),
                            port=event_data.get('Port') or event_data.get('SourcePort'),
                            file_path=event_data.get('TargetFilename') or event_data.get('FileName'),
                            registry_key=event_data.get('TargetObject'),
                            raw_data=event_data,
                            message=xml
                        )
                        
                        events.append(event)
                    
                    except Exception as e:
                        # Skip malformed records
                        continue
        
        except Exception as e:
            print(f"[!] Error parsing EVTX: {e}")
        
        return events
    
    def _map_level(self, level: str) -> str:
        """Map numeric level to text"""
        level_map = {
            '0': 'Information',
            '1': 'Critical',
            '2': 'Error',
            '3': 'Warning',
            '4': 'Information',
            '5': 'Verbose'
        }
        return level_map.get(str(level), 'Information')


class JSONParser(BaseLogParser):
    """Parser for JSON log files"""
    
    def can_parse(self, file_path: str) -> bool:
        """Check if file is JSON format"""
        if not file_path.lower().endswith('.json'):
            return False
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                first_char = f.read(1)
                return first_char in ['{', '[']
        except:
            return False
    
    def parse(self, file_path: str, max_events: int = 50000) -> List[NormalizedEvent]:
        """Parse JSON log file"""
        events = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Handle both single object and array
            if isinstance(data, dict):
                data = [data]
            
            for i, record in enumerate(data):
                if i >= max_events:
                    break
                
                # Try to extract common fields
                event = NormalizedEvent(
                    event_id=record.get('EventID') or record.get('event_id') or record.get('id'),
                    timestamp=record.get('TimeCreated') or record.get('timestamp') or record.get('@timestamp'),
                    level=record.get('Level') or record.get('level') or 'Information',
                    source=record.get('Source') or record.get('source') or record.get('SourceName'),
                    computer=record.get('Computer') or record.get('computer') or record.get('host'),
                    process_name=record.get('ProcessName') or record.get('process_name') or record.get('Image'),
                    process_id=record.get('ProcessId') or record.get('process_id'),
                    user=record.get('User') or record.get('user') or record.get('SubjectUserName'),
                    command_line=record.get('CommandLine') or record.get('command_line'),
                    parent_process=record.get('ParentImage') or record.get('parent_process'),
                    ip_address=record.get('IpAddress') or record.get('ip') or record.get('src_ip'),
                    port=record.get('Port') or record.get('port') or record.get('src_port'),
                    file_path=record.get('TargetFilename') or record.get('file_path'),
                    registry_key=record.get('TargetObject') or record.get('registry_key'),
                    raw_data=record,
                    message=record.get('Message') or record.get('message') or str(record)
                )
                
                events.append(event)
        
        except Exception as e:
            print(f"[!] Error parsing JSON: {e}")
        
        return events


class CSVParser(BaseLogParser):
    """Parser for CSV log files"""
    
    def can_parse(self, file_path: str) -> bool:
        """Check if file is CSV format"""
        if not file_path.lower().endswith('.csv'):
            return False
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                sniffer = csv.Sniffer()
                sample = f.read(4096)
                sniffer.sniff(sample)
                return True
        except:
            return False
    
    def parse(self, file_path: str, max_events: int = 50000) -> List[NormalizedEvent]:
        """Parse CSV log file"""
        events = []
        
        try:
            if PANDAS_AVAILABLE:
                # Use pandas for better CSV handling
                df = pd.read_csv(file_path, nrows=max_events)
                
                for _, row in df.iterrows():
                    event = self._parse_csv_row(row.to_dict())
                    events.append(event)
            else:
                # Fallback to standard csv module
                with open(file_path, 'r', encoding='utf-8') as f:
                    reader = csv.DictReader(f)
                    for i, row in enumerate(reader):
                        if i >= max_events:
                            break
                        event = self._parse_csv_row(row)
                        events.append(event)
        
        except Exception as e:
            print(f"[!] Error parsing CSV: {e}")
        
        return events
    
    def _parse_csv_row(self, row: Dict[str, Any]) -> NormalizedEvent:
        """Parse a single CSV row"""
        # Flexible column mapping - try common variations
        return NormalizedEvent(
            event_id=row.get('EventID') or row.get('Event ID') or row.get('event_id') or row.get('ID'),
            timestamp=row.get('TimeCreated') or row.get('Time') or row.get('timestamp') or row.get('DateTime'),
            level=row.get('Level') or row.get('Severity') or 'Information',
            source=row.get('Source') or row.get('SourceName') or row.get('Provider'),
            computer=row.get('Computer') or row.get('Host') or row.get('Hostname'),
            process_name=row.get('ProcessName') or row.get('Process') or row.get('Image'),
            process_id=row.get('ProcessId') or row.get('PID'),
            user=row.get('User') or row.get('Username') or row.get('Account'),
            command_line=row.get('CommandLine') or row.get('Command'),
            parent_process=row.get('ParentImage') or row.get('ParentProcess'),
            ip_address=row.get('IpAddress') or row.get('IP') or row.get('SourceIP'),
            port=row.get('Port') or row.get('SourcePort'),
            file_path=row.get('TargetFilename') or row.get('FilePath') or row.get('File'),
            registry_key=row.get('TargetObject') or row.get('RegistryKey'),
            raw_data=row,
            message=row.get('Message') or str(row)
        )


class XMLParser(BaseLogParser):
    """Parser for XML log files"""
    
    def can_parse(self, file_path: str) -> bool:
        """Check if file is XML format"""
        if not file_path.lower().endswith('.xml'):
            return False
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read(100)
                return content.strip().startswith('<?xml') or content.strip().startswith('<')
        except:
            return False
    
    def parse(self, file_path: str, max_events: int = 50000) -> List[NormalizedEvent]:
        """Parse XML log file"""
        events = []
        
        try:
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            # Try to find event nodes (common patterns)
            event_nodes = []
            for pattern in ['Event', 'event', 'LogEntry', 'Record']:
                event_nodes = root.findall(f".//{pattern}")
                if event_nodes:
                    break
            
            if not event_nodes:
                # Treat each child of root as an event
                event_nodes = list(root)
            
            for i, node in enumerate(event_nodes[:max_events]):
                event_data = self._parse_xml_node(node)
                event = NormalizedEvent(**event_data)
                events.append(event)
        
        except Exception as e:
            print(f"[!] Error parsing XML: {e}")
        
        return events
    
    def _parse_xml_node(self, node: ET.Element) -> Dict[str, Any]:
        """Parse XML node to extract event data"""
        data = {}
        
        # Extract attributes
        data.update(node.attrib)
        
        # Extract child elements
        for child in node:
            tag = child.tag.split('}')[-1]  # Remove namespace
            value = child.text or child.attrib
            data[tag] = value
        
        # Try to map to standard fields
        return {
            'event_id': data.get('EventID') or data.get('Id') or data.get('id'),
            'timestamp': data.get('TimeCreated') or data.get('Time') or data.get('timestamp'),
            'level': data.get('Level') or data.get('Severity'),
            'source': data.get('Source') or data.get('Provider'),
            'computer': data.get('Computer') or data.get('Host'),
            'message': data.get('Message') or ET.tostring(node, encoding='unicode'),
            'raw_data': data
        }


class TXTParser(BaseLogParser):
    """Parser for plain text log files"""
    
    # Common log patterns
    PATTERNS = [
        # Windows Event Log format
        r'EventID:\s*(\d+)',
        r'Event\s+ID:\s*(\d+)',
        # Syslog format
        r'<(\d+)>',
        # Generic patterns
        r'ID=(\d+)',
        r'Code:\s*(\d+)',
    ]
    
    def can_parse(self, file_path: str) -> bool:
        """Check if file is plain text"""
        return file_path.lower().endswith('.txt') or file_path.lower().endswith('.log')
    
    def parse(self, file_path: str, max_events: int = 50000) -> List[NormalizedEvent]:
        """Parse text log file"""
        events = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            current_event = []
            for i, line in enumerate(lines):
                if i >= max_events:
                    break
                
                line = line.strip()
                if not line:
                    if current_event:
                        # Parse accumulated lines
                        event = self._parse_text_block('\n'.join(current_event))
                        events.append(event)
                        current_event = []
                else:
                    current_event.append(line)
            
            # Parse last event
            if current_event:
                event = self._parse_text_block('\n'.join(current_event))
                events.append(event)
        
        except Exception as e:
            print(f"[!] Error parsing TXT: {e}")
        
        return events
    
    def _parse_text_block(self, text: str) -> NormalizedEvent:
        """Parse a block of text to extract event data"""
        event_id = None
        timestamp = None
        
        # Try to extract Event ID
        for pattern in self.PATTERNS:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                try:
                    event_id = int(match.group(1))
                    break
                except:
                    pass
        
        # Try to extract timestamp (common formats)
        timestamp_patterns = [
            r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}',
            r'\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}',
        ]
        for pattern in timestamp_patterns:
            match = re.search(pattern, text)
            if match:
                timestamp = match.group(0)
                break
        
        return NormalizedEvent(
            event_id=event_id,
            timestamp=timestamp,
            message=text,
            raw_data={'raw_text': text}
        )


def detect_log_format(file_path: str) -> Optional[BaseLogParser]:
    """
    Auto-detect log format and return appropriate parser
    
    Args:
        file_path: Path to log file
        
    Returns:
        Parser instance or None if format not supported
    """
    parsers = [
        EVTXParser(),
        JSONParser(),
        CSVParser(),
        XMLParser(),
        TXTParser(),
    ]
    
    for parser in parsers:
        if parser.can_parse(file_path):
            return parser
    
    return None


def parse_log_file(file_path: str, max_events: int = 50000) -> tuple[List[NormalizedEvent], str]:
    """
    Parse log file with auto-format detection
    
    Args:
        file_path: Path to log file
        max_events: Maximum number of events to parse
        
    Returns:
        Tuple of (events list, format name)
    """
    parser = detect_log_format(file_path)
    
    if not parser:
        raise ValueError(f"Unsupported log format: {file_path}")
    
    format_name = parser.__class__.__name__.replace('Parser', '').upper()
    events = parser.parse(file_path, max_events)
    
    return events, format_name


def extract_event_ids(events: List[NormalizedEvent]) -> List[int]:
    """
    Extract event IDs from normalized events
    
    Args:
        events: List of normalized events
        
    Returns:
        List of event IDs
    """
    event_ids = []
    for event in events:
        if event.event_id is not None:
            try:
                event_ids.append(int(event.event_id))
            except:
                pass
    return event_ids
