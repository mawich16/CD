import socket
import time
import threading
import json
import string
import itertools
import base64
import http.client
import logging
from typing import Optional, Set
from datetime import datetime, timedelta
import http.client

# Constants (should match server settings)
BANNED_TIME = 2400  # miliseconds


# Logging Configuration
logging.basicConfig(
    level=logging.DEBUG,
    format="%(levelname)s %(asctime)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

class PasswordCracker:
    def __init__(self):
        self.server_host = "host.docker.internal"
        self.server_port = 8000
        self.peer_port = 9000
        self.peers: Set[str] = set()
        self.found_password = False
        self.password_result = None
        self.banned_until: Optional[datetime] = None
        self.wrong_tries = 0  
        
        # Password generation parameters
        self.charset = string.ascii_letters + string.digits
        self.max_length = float('inf')  # No max length
        
        # Coordination
        self.work_assignment = {}
        self.is_coordinator = False
        self.my_ip = self.get_my_ip()
        self.coordinator_ip = None
        self.last_coordinator_contact = datetime.now()
        self.coordinator_timeout = 10  # seconds

        # Work state tracking
        self.global_progress = {
            'current_length': 0,
            'completed_lengths': [],
            'passwords_tried': 0,
            'last_password': None,
            'peers_cached': []
        }

        # Threading
        self.running = True


    def get_my_ip(self) -> str:
        """Get container's IP address"""
        try:
            # Connect to a dummy address to get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            # Error message and self.running = False
            logger.error("Failed to get IP address")
            self.running = False
            return ""


    def process_peer_message(self, message: dict) -> Optional[dict]:
        """Process messages from other peers"""
        msg_type = message.get('type')
        
        if msg_type == 'password_found':
            self.found_password = True
            self.password_result = message.get('password')
            logger.info(f"Password found by peer: {self.password_result}")
            return {'status': 'acknowledged'}
            
        elif msg_type == 'work_assignment':
            self.work_assignment = message.get('assignment', {})
            self.global_progress.update(message.get('global_progress', {}))
            self.last_coordinator_contact = datetime.now()
            logger.info(f"Global progress: {self.global_progress}")
            return {'status': 'acknowledged'}
            
        elif msg_type == 'status_request':
            return {
                'status': 'active',
                'banned_until': self.banned_until.isoformat() if self.banned_until else None,
                'my_ip': self.my_ip,
                'global_progress': self.global_progress,
                'is_coordinator': self.is_coordinator 
            }
        
        elif msg_type == 'coordinator_election':
            proposed_coordinator = message.get('coordinator_ip')
            if self.should_accept_coordinator():
                self.coordinator_ip = proposed_coordinator
                self.is_coordinator = (proposed_coordinator == self.my_ip)
                self.last_coordinator_contact = datetime.now()
                logger.info(f"Accepted new coordinator: {proposed_coordinator}")
                return {'status': 'accepted', 'global_progress': self.global_progress}
            else:
                return {'status': 'rejected'}
                
        elif msg_type == 'heartbeat':
            if message.get('coordinator_ip') == self.coordinator_ip:
                self.last_coordinator_contact = datetime.now()
                return {'status': 'acknowledged', 'global_progress': self.global_progress}
        
        return None
    

    def send_to_peers(self, message: dict, peers_list: list = None) -> list:
        """Send message to all peers with backward compatibility"""
        responses = []
        if peers_list is None:
            peers_list = self.peers
        for peer_ip in peers_list:

            # #Protocol prefixed length
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(6)
                sock.connect((peer_ip, self.peer_port))
                
                # Send message with length prefix
                message_bytes = json.dumps(message).encode('utf-8')
                message_length = len(message_bytes)
                
                # Send length first (4 bytes, big-endian)
                sock.send(message_length.to_bytes(4, 'big'))
                # Then send the actual message
                sock.send(message_bytes)
                
                # Receive response length first
                length_bytes = sock.recv(4)
                if len(length_bytes) == 4:
                    response_length = int.from_bytes(length_bytes, 'big')
                    
                    # Sanity check for response length
                    if response_length <= 1024 * 1024:  # 1MB limit
                        # Receive the actual response in chunks
                        response_data = b''
                        while len(response_data) < response_length:
                            chunk = sock.recv(min(4096, response_length - len(response_data)))
                            if not chunk:
                                break
                            response_data += chunk
                        
                        if len(response_data) == response_length:
                            response = json.loads(response_data.decode('utf-8'))
                            responses.append((peer_ip, response))
                
                sock.close()
                
            except Exception as e:
                logger.debug(f"Failed to send to {peer_ip}: {e}")
        return responses

    def handle_peer_connection(self, client_socket):
        """Handle incoming peer connections with proper message size handling"""
        try:
            # Receive message length first (4 bytes)
            length_bytes = client_socket.recv(4)
            if len(length_bytes) < 4:
                return
                
            message_length = int.from_bytes(length_bytes, 'big')
            
            # Receive the actual message in chunks
            message_data = b''
            while len(message_data) < message_length:
                chunk = client_socket.recv(min(4096, message_length - len(message_data)))
                if not chunk:
                    break
                message_data += chunk

            if len(message_data) == message_length:
                message = json.loads(message_data.decode('utf-8'))
                response = self.process_peer_message(message)

                if response:
                    # Send response with length prefix
                    response_bytes = json.dumps(response).encode('utf-8')
                    response_length = len(response_bytes)
                    
                    client_socket.send(response_length.to_bytes(4, 'big'))
                    client_socket.send(response_bytes)
                    
        except Exception as e:
            logger.error(f"Error handling peer connection: {e}")
        finally:
            client_socket.close()

    def should_accept_coordinator(self) -> bool:
        """Decide whether to accept a proposed coordinator"""
        if not self.coordinator_ip:
            return True
        
        time_since_contact = (datetime.now() - self.last_coordinator_contact).total_seconds()
        if time_since_contact > self.coordinator_timeout:
            return True
            

    def elect_new_coordinator(self) -> bool:
        """Attempt to become the new coordinator"""
        logger.info("Starting coordinator election...")
        
        # Check if I should be coordinator (lowest IP of active nodes)
        active_peers = [self.my_ip]

        responses = self.send_to_peers({'type': 'status_request'})
        for peer_ip, response in responses:
            if response.get('status') == 'active':
                    active_peers.append(peer_ip)

        active_peers.sort()
        self.peers = set(active_peers) - {self.my_ip}
        should_be_coordinator = (active_peers[0] == self.my_ip)
        
        votes = 1 # Vote for myself

        if should_be_coordinator:
            # Propose myself as coordinator
            election_message = {
                'type': 'coordinator_election',
                'coordinator_ip': self.my_ip,
                'global_progress': self.global_progress
            }
            
            responses = self.send_to_peers(election_message)
            for peer_ip, response in responses:
                if response.get('status') == 'accepted':
                    votes += 1
            # Need majority to become coordinator
            total_active = len(active_peers)
            if votes > total_active / 2:
                self.is_coordinator = True
                self.coordinator_ip = self.my_ip
                self.last_coordinator_contact = datetime.now()
                logger.info(f"Elected as coordinator with {votes}/{total_active} votes")
                return True
            else:
                logger.info(f"Failed election with {votes}/{total_active} votes")
                return False
        else:
            logger.info(f"Not lowest IP, {active_peers[0]} should be coordinator")
            return False


    def merge_global_progress(self, peer_progress: dict):
        """Merge global progress from peers"""
        if not peer_progress:
            return
            
        # Take the maximum current length
        peer_length = peer_progress.get('current_length', 1)
        self.global_progress['current_length'] = max(
            self.global_progress['current_length'], 
            peer_length
        )
        
        # Merge completed lengths
        peer_completed = list(set(peer_progress.get('completed_lengths', [])))
        self.global_progress['completed_lengths'] = list(set(self.global_progress['completed_lengths'] + peer_completed))

        # Take maximum passwords tried
        peer_tried = peer_progress.get('passwords_tried', 0)
        self.global_progress['passwords_tried'] = self.global_progress.get('passwords_tried', 0) + peer_tried


    def check_coordinator_health(self):
        """Check if coordinator is still alive"""
        if self.coordinator_ip:
            time_since_contact = (datetime.now() - self.last_coordinator_contact).total_seconds()

            responses = self.send_to_peers({'type': 'status_request'}, peers_list=[self.coordinator_ip])
            for peer_ip, response in responses:
                if response.get('status') == 'active':
                    self.last_coordinator_contact = datetime.now()
                    return True
            
            if time_since_contact > self.coordinator_timeout:
                logger.warning(f"Coordinator {self.coordinator_ip} seems dead, starting election")
                self.coordinator_ip = None
                return False
        return True
    
    
    def send_heartbeat(self):
        """Send heartbeat to all peers (coordinator only)"""
        if not self.is_coordinator:
            return
            
        heartbeat_message = {
            'type': 'heartbeat',
            'coordinator_ip': self.my_ip,
            'global_progress': self.global_progress
        }

        try:
            responses = self.send_to_peers(heartbeat_message)

            if (len(responses) != len(self.peers)):
                logger.warning("Not all peers responded to heartbeat, coordinating work...")
                self.coordinate_work()
            else:
                for peer_ip, response in responses:
                    if response:
                        if response.get('status') == 'acknowledged':
                            logger.debug(f"Heartbeat acknowledged by {peer_ip}")
        except Exception as e:
            logger.error(f"Heartbeat error: {e}")
            self.coordinate_work()


    def heartbeat_monitor(self):
        """Monitor coordinator health and handle elections"""
        try:
            if not self.check_coordinator_health():
                logger.info("Coordinator failed, pausing work...")

                # Coordinator is dead, try to elect new one
                if self.elect_new_coordinator():
                    # I became coordinator, redistribute work
                    time.sleep(1)
                    self.coordinate_work()
        except Exception as e:
            logger.error(f"Heartbeat monitor error: {e}")
            time.sleep(5)


    def start_peer_server(self):
        """Start server to communicate with other peers"""
        def server_thread():
            try:
                server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server_socket.bind(('0.0.0.0', self.peer_port))
                server_socket.listen(5)
                server_socket.settimeout(1)
                
                logger.info(f"Peer server started on port {self.peer_port}")
                
                while self.running:
                    try:
                        client_socket, addr = server_socket.accept()
                        threading.Thread(target=self.handle_peer_connection, 
                                       args=(client_socket,), daemon=True).start()
                    except socket.timeout:
                        continue
                    except Exception as e:
                        if self.running:
                            logger.error(f"Peer server error: {e}")
                        break
                        
            except Exception as e:
                logger.error(f"Failed to start peer server: {e}")
        
        threading.Thread(target=server_thread, daemon=True).start()

 
    def discover_peers(self):
        """Discover other worker containers in the network"""
        logger.info("Discovering peers...")
        
        # Try to find peers by scanning common Docker network IPs
        base_ip = ".".join(self.my_ip.split(".")[:-1]) + "."
        
        i = 1 # Docker usually assigns IPs sequentially
        while len(self.peers) < 2:
            peer_ip = base_ip + str(i)
            if peer_ip == self.my_ip:
                i += 1
                continue
                
            try:
                # Try to connect to peer
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((peer_ip, self.peer_port))
                sock.close()
                
                if result == 0:
                    self.peers.add(peer_ip)
                    logger.info(f"Found peer: {peer_ip}")
            except Exception:
                pass
            i += 1
        
        logger.info(f"Found {len(self.peers)} peers")
        
        # Determine coordinator
        self.assign_coordinator()


    def assign_coordinator(self):
        """Assign the coordinator role based on lowest IP"""
        active_peers = list(self.peers) + [self.my_ip]
        active_peers.sort()
        self.is_coordinator = (active_peers[0] == self.my_ip)
        
        if self.is_coordinator:
            self.coordinator_ip = self.my_ip
            logger.info("I am the coordinator")
        else:
            self.coordinator_ip = active_peers[0]
            logger.info(f"Coordinator is: {active_peers[0]}")   

        self.last_coordinator_contact = datetime.now()


    def generate_passwords(self, length: int, start_index: int = 0, step: int = 1):
        """Generate passwords of given length with work distribution"""
        total_combinations = len(self.charset) ** length
        
        logger.info(f"Generating passwords of length {length}, start_index={start_index}, step={step}")
        
        # Generate all combinations and take every 'step'th starting from 'start_index'
        count = 0
        for password_tuple in itertools.product(self.charset, repeat=length):
            if count % step == start_index:
                password = "".join(password_tuple)
                yield password
            count += 1
            
            if count >= total_combinations:
                break


    def coordinate_work(self):
        """Coordinate work distribution among peers (coordinator only)"""

        active_peers = [self.my_ip]

        while True:
            responses = self.send_to_peers({'type': 'status_request'})
            completed_lengths = [ response.get('global_progress', {}).get('completed_lengths',[])
                                    for _, response in responses
                                        if response.get('status') == 'active'
                                ]
            completed_lengths = [cl for cl in completed_lengths if cl is not None]
            is_first_time = all(lp == None for lp in [ response.get('global_progress', {}).get('last_password', None) 
                                                        for _, response in responses
                                                            if response.get('status') == 'active'])

            if len(responses) == self.peers.__len__() or is_first_time:
                if all(cl == completed_lengths[0] for cl in completed_lengths):
                    for peer_ip, response in responses:
                        if response.get('status') == 'active':
                                # Merge progress from active peer
                                active_peers.append(peer_ip)
                                if not is_first_time: 
                                    peer_progress = response.get('global_progress', {})
                                    self.merge_global_progress(peer_progress)
                    break
                else:
                    logger.info("Peers not synchronized yet...")
                    time.sleep(3)
            else:
                logger.info("Waiting for more peers...")
                time.sleep(3)
                for peer_ip, response in responses:
                    if response.get('status') == 'active':
                            # Merge progress from active peer
                            active_peers.append(peer_ip)
                            peer_progress = response.get('global_progress', {})
                            self.merge_global_progress(peer_progress)
                break
                
        # Use global progress to determine current work
        current_length = self.global_progress.get('current_length', 0)
        assignment = {}
        total_peers = len(active_peers)

        if total_peers == 0:
            return
        
        # Initialize peers_cached on first run or when it's empty
        if len(self.global_progress['peers_cached']) == 0:
            self.global_progress['peers_cached'] = active_peers
    
        if self.global_progress['passwords_tried'] < current_length ** len(self.charset) and not is_first_time:

            inactive_indexes = [
                i for i, peer in enumerate(sorted(self.global_progress['peers_cached']))
                if peer not in active_peers
            ]
            not_tested_passwords = [
                list(self.generate_passwords(current_length, start_index=i, step=len(self.global_progress['peers_cached'])))
                for i in inactive_indexes
            ]

            logger.info(f"Reassigning lost work with peers {active_peers} on length {current_length}")
            for i, peer_ip in enumerate(active_peers):
                assignment[peer_ip] = {
                    'start_index': i,
                    'step': total_peers,
                    'passwords': [ password for index, password in enumerate(not_tested_passwords) if index % total_peers == i ],
                }
            
            # Send assignments to peers
            message = {
                'type': 'work_assignment',
                'assignment': assignment,
                'global_progress': self.global_progress
            }

            self.peers = set(active_peers) - {self.my_ip}
            self.global_progress['peers_cached'] = active_peers

        else:
            # Distribute work among active peers
            for i, peer_ip in enumerate(active_peers):
                assignment[peer_ip] = {
                    'start_index': i,
                    'step': total_peers,
                    'length': current_length + 1
                }

            # Remove exited peers
            self.peers = set(active_peers) - {self.my_ip}
            self.global_progress['current_length'] = current_length + 1

            # Send assignments to peers
            message = {
                'type': 'work_assignment',
                'assignment': assignment,
                'global_progress': self.global_progress
            }
            logger.info(f"Coordinated work for {total_peers} peers on length {current_length + 1}")
        
        self.send_to_peers(message)

        # Set my own assignment
        self.work_assignment = assignment
    
    
    def test_password(self, password: str) -> bool:
        """Test a password against the server"""
        if self.found_password:
            return False
            
        # Check if we're banned
        if self.banned_until and datetime.now() < self.banned_until:
            return False

        try:
            # Prepare HTTP Basic Auth
            credentials = base64.b64encode(f"root:{password}".encode()).decode()
            headers = {
                'Authorization': f'Basic {credentials}',
            }
            
            # Make HTTP request
            conn = http.client.HTTPConnection(self.server_host, self.server_port, timeout=5)
            conn.request("GET", "/", headers=headers)
            response = conn.getresponse()
            
            if response.status == 200:
                # Password found!
                self.found_password = True
                self.password_result = password
                logger.info(f"PASSWORD FOUND: {password}")
                
                # Notify peers
                self.send_to_peers({
                    'type': 'password_found',
                    'password': password
                })
                
                conn.close()
                return True
                
            elif response.status == 401:
                # Wrong password or banned
                conn.close()            
                self.wrong_tries += 1
                if self.wrong_tries >= 10:
                    self.banned_until = datetime.now() + timedelta(milliseconds=BANNED_TIME)
                    self.wrong_tries = 0
                    time.sleep(BANNED_TIME / 1000)
                return False
            else:
                logger.warning(f"Unexpected response: {response.status}")
                conn.close()
                return False
                
        except Exception as e:
            logger.error(f"Error testing password '{password}': {e}")
            
            return False
    
   
    def crack_passwords(self):
        """Main password cracking loop"""
        logger.info("Starting password cracking...")
        
        while not self.found_password and self.running:
            # Wait for work assignment if not coordinator
            if not self.is_coordinator and not self.work_assignment:
                logger.info("Waiting for work assignment...")
                continue

            # Get work assignment using global progress
            current_length = self.global_progress['current_length']
            my_assignment = self.work_assignment.get(self.my_ip, {
                'start_index': 0,
                'step': 1,
                'length': current_length
            })
            
            start_index = my_assignment['start_index']
            step = my_assignment['step']
            length = my_assignment['length']
            
            passwords_tried = 0

            if 'passwords' in my_assignment:
                count = 0
                for password_tuple in my_assignment['passwords']:
                    if count % step == start_index:
                        if self.test_password(password_tuple):
                            return  # Password found!
                        
                        passwords_tried += 1
                        self.global_progress['passwords_tried'] += 1
                        self.global_progress['last_password'] = password

                        # Progress logging
                        if passwords_tried % 50 == 0:
                            logger.info(f"Tried {passwords_tried} passwords of length {length}")

                            if self.is_coordinator:
                                logger.info("Sending heartbeat!")
                                self.send_heartbeat()

                        if passwords_tried % 100 == 0 and not self.is_coordinator:
                            # Check coordinator health
                            self.heartbeat_monitor()
                    count += 1

            else:
                for password in self.generate_passwords(length, start_index, step):
                    if self.found_password:
                        break

                    if self.test_password(password):
                        return  # Password found!
                    
                    passwords_tried += 1
                    self.global_progress['passwords_tried'] += 1
                    self.global_progress['last_password'] = password

                    # Progress logging
                    if passwords_tried % 50 == 0:
                        logger.info(f"Tried {passwords_tried} passwords of length {length}")

                        if self.is_coordinator:
                            logger.info("Sending heartbeat!")
                            self.send_heartbeat()

                    if passwords_tried % 100 == 0 and not self.is_coordinator:
                            # Check coordinator health
                            self.heartbeat_monitor()
                    
            # Mark this length as completed for this worker's part
            logger.info(f"Completed my part of length {length} passwords")
            self.global_progress['completed_lengths'].append(length)

            

            if not self.found_password:
                if self.is_coordinator:
                    time.sleep(1)
                    self.coordinate_work()
                else:
                    while (not self.found_password and 
                           self.global_progress['current_length'] == length and
                           self.running):
                        time.sleep(2)
    

    def run(self):
        """Main execution function"""
        try:
            logger.info(f"Starting worker with IP: {self.my_ip}")
            
            self.start_peer_server()
            
            # Wait a bit for all containers to start
            time.sleep(3)
            
            self.discover_peers()
            
            # Wait for network stabilization
            time.sleep(2)
            
            if self.is_coordinator:
                self.coordinate_work()
            
            self.crack_passwords()
            
            if self.found_password:
                logger.info(f"SUCCESS! Password is: {self.password_result}")
            else:
                logger.info("Password cracking completed without finding password")
                
        except KeyboardInterrupt:
            logger.info("Stopping worker...")
        except Exception as e:
            logger.error(f"Worker error: {e}")
        finally:
            self.running = False

if __name__ == "__main__":
    cracker = PasswordCracker()
    cracker.run()